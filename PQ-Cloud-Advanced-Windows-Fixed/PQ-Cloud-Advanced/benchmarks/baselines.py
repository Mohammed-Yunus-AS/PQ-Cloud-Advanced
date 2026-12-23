"""Baselines used in the evaluation.

UGBaseline   : the structure of the original UG project, corrected and modernised so the comparison is fair:
               RSA-2048-OAEP key wrap + AES-256-GCM over the WHOLE file (in memory) + RSA-PSS signature of SHA-256(plaintext).
NaiveChunk   : the common do-it-yourself streaming scheme: per-chunk AES-GCM with a counter nonce, one shared key,
               no 'last chunk' flag, no header binding, no signature.
"""
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def rsa_keygen(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


class UGBaseline:
    def __init__(self, sender_priv, rcpt_priv):
        self.s, self.r = sender_priv, rcpt_priv

    def encrypt_bytes(self, data: bytes):
        key, nonce = AESGCM.generate_key(256), os.urandom(12)
        wrapped = self.r.public_key().encrypt(key, OAEP)
        sig = self.s.sign(data, PSS, hashes.SHA256())
        return {"wrapped": wrapped, "nonce": nonce, "sig": sig, "ct": AESGCM(key).encrypt(nonce, data, wrapped)}

    def decrypt_bytes(self, parts) -> bytes:
        key = self.r.decrypt(parts["wrapped"], OAEP)
        data = AESGCM(key).decrypt(parts["nonce"], parts["ct"], parts["wrapped"])   # raises InvalidTag
        self.s.public_key().verify(parts["sig"], data, PSS, hashes.SHA256())        # raises InvalidSignature
        return data

    def encrypt_file(self, src, dst):
        with open(src, "rb") as f:
            data = f.read()
        p = self.encrypt_bytes(data)
        with open(dst, "wb") as f:
            f.write(struct.pack(">HHH", len(p["wrapped"]), len(p["nonce"]), len(p["sig"])))
            f.write(p["wrapped"] + p["nonce"] + p["sig"])
            f.write(p["ct"])

    def decrypt_file(self, src, dst):
        with open(src, "rb") as f:
            a, b, c = struct.unpack(">HHH", f.read(6))
            wrapped, nonce, sig = f.read(a), f.read(b), f.read(c)
            ct = f.read()
        data = self.decrypt_bytes({"wrapped": wrapped, "nonce": nonce, "sig": sig, "ct": ct})
        with open(dst, "wb") as f:
            f.write(data)


class NaiveChunk:
    def __init__(self, rcpt_priv, chunk=1024):
        self.r, self.cs = rcpt_priv, chunk

    def encrypt_bytes(self, data: bytes, key=None):
        key = key or AESGCM.generate_key(256)
        a = AESGCM(key)
        chunks = [a.encrypt((i // self.cs).to_bytes(12, "big"), data[i:i + self.cs], b"") for i in range(0, max(len(data), 1), self.cs)]
        return {"wrapped": self.r.public_key().encrypt(key, OAEP), "chunks": chunks, "key": key}

    def decrypt_bytes(self, parts) -> bytes:
        a = AESGCM(self.r.decrypt(parts["wrapped"], OAEP))
        return b"".join(a.decrypt(i.to_bytes(12, "big"), c, b"") for i, c in enumerate(parts["chunks"]))
