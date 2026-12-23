import io
import re

import pytest

from pqcloud.webapp import create_app
from pqcloud.primitives import pq_available


@pytest.fixture()
def app(tmp_path):
    return create_app(str(tmp_path / "d"), scrypt_n=2 ** 10)


def tok(c):
    html = c.get("/").get_data(as_text=True)
    return re.search(r'name="_csrf" value="([0-9a-f]+)"', html).group(1)


def register(app, name):
    c = app.test_client()
    r = c.post("/", data={"_csrf": tok(c), "mode": "register", "username": name,
                          "password": f"login-pass-{name}", "key_passphrase": f"key-phrase-{name}"}, follow_redirects=True)
    assert b"Upload" in r.data
    return c


def t(c):
    return re.search(r'name="_csrf" value="([0-9a-f]+)"', c.get("/dashboard").get_data(as_text=True)).group(1)


def test_full_flow(app):
    a, b = register(app, "alice"), register(app, "bob")
    payload = b"top secret " * 50_000
    pq = pq_available()
    lifetime = "20" if pq else "1"
    r = a.post("/upload", data={"_csrf": t(a), "file": (io.BytesIO(payload), "doc.txt"), "recipients": ["bob"],
                                "suite": "auto", "lifetime_years": lifetime, "key_passphrase": "key-phrase-alice"},
               content_type="multipart/form-data", follow_redirects=True)
    expected_suite = b"PQH" if pq else b"ECC"
    assert b"Encrypted and stored" in r.data and expected_suite in r.data
    oid = re.search(r"/download/([0-9a-f]{32})", r.get_data(as_text=True)).group(1)
    # Bob downloads and gets the exact plaintext
    download_data = {"_csrf": t(b), "key_passphrase": "key-phrase-bob"}
    if pq:
        download_data["require_pq"] = "1"
    r = b.post(f"/download/{oid}", data=download_data)
    assert r.status_code == 200 and r.data == payload
    # wrong passphrase -> refused, no data
    r = b.post(f"/download/{oid}", data={"_csrf": t(b), "key_passphrase": "wrong-phrase-x"}, follow_redirects=True)
    assert b"Wrong key passphrase" in r.data
    # no CSRF -> 400
    assert b.post(f"/download/{oid}", data={"key_passphrase": "key-phrase-bob"}).status_code == 400
    # audit passes
    assert b"PASS" in a.post(f"/audit/{oid}", data={"_csrf": t(a), "k": "8"}).data
    # hard revoke bob: he can no longer decrypt
    a.post(f"/revoke/{oid}", data={"_csrf": t(a), "target": "bob", "hard": "1", "key_passphrase": "key-phrase-alice"})
    dash = b.get("/dashboard").get_data(as_text=True)
    assert "doc.txt" not in dash
    # strangers cannot reach objects
    c = register(app, "mallory")
    assert c.post(f"/download/{oid}", data={"_csrf": t(c), "key_passphrase": "key-phrase-mallory"}).status_code == 404


def test_login_throttle_and_auth_required(app):
    c = app.test_client()
    assert c.get("/dashboard").status_code == 302
    for _ in range(6):
        r = c.post("/", data={"_csrf": tok(c), "mode": "login", "username": "x", "password": "y"})
    assert b"Too many failed attempts" in r.data
