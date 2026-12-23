#!/usr/bin/env bash
# End-to-end PQ-Cloud demonstration: identity -> file encryption -> vault upload -> audit -> download.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -z "${PQCLOUD_PASSPHRASE:-}" ]]; then
  read -r -s -p "Choose a key passphrase (at least 10 characters): " PQCLOUD_PASSPHRASE
  echo
  export PQCLOUD_PASSPHRASE
fi
if [[ ${#PQCLOUD_PASSPHRASE} -lt 10 ]]; then
  echo "PQCLOUD_PASSPHRASE must be at least 10 characters." >&2
  exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/identities"

HAS_PQ="$(python -c 'from pqcloud.primitives import pq_available; print("1" if pq_available() else "0")')"
if [[ "$HAS_PQ" == "1" ]]; then
  SUITE="PQH-AESGCM"
  KEYGEN_FLAG=()
  PQ_FLAG=(--require-pq)
  echo "Post-quantum library detected: running ML-KEM/ML-DSA hybrid demo."
else
  SUITE="ECC-AESGCM"
  KEYGEN_FLAG=(--classical)
  PQ_FLAG=()
  echo "Native liboqs not detected: running the classical fallback demo."
  echo "Install liboqs to exercise PQ-hybrid key establishment and signatures."
fi

python -m pqcloud keygen alice --out "$TMP/identities" "${KEYGEN_FLAG[@]}"
python -m pqcloud keygen bob --out "$TMP/identities" "${KEYGEN_FLAG[@]}"
python - "$TMP/payload.bin" <<'PY'
import os, sys
with open(sys.argv[1], "wb") as f:
    f.write((b"PQ-Cloud advanced project demonstration\n" * 8192) + os.urandom(8192))
print(f"Created demonstration payload: {os.path.getsize(sys.argv[1]):,} bytes")
PY

python -m pqcloud encrypt "$TMP/payload.bin" -o "$TMP/payload.pqc" \
  --from "$TMP/identities/alice.id" --to "$TMP/identities/bob.pub" \
  --suite "$SUITE" --chunk 16384
python -m pqcloud info "$TMP/payload.pqc"
python -m pqcloud decrypt "$TMP/payload.pqc" -o "$TMP/recovered.bin" \
  --as "$TMP/identities/bob.id" --sender "$TMP/identities/alice.pub" "${PQ_FLAG[@]}"
cmp "$TMP/payload.bin" "$TMP/recovered.bin"
echo "PASS: standalone encryption/decryption and integrity verification."

UPLOAD_OUTPUT="$(python -m pqcloud vault --store "$TMP/vault" upload "$TMP/payload.bin" \
  --from "$TMP/identities/alice.id" --to "$TMP/identities/bob.pub" --suite "$SUITE")"
printf '%s\n' "$UPLOAD_OUTPUT"
OID="$(printf '%s\n' "$UPLOAD_OUTPUT" | awk '/object id / {print $3}')"
if [[ ! "$OID" =~ ^[0-9a-f]{32}$ ]]; then
  echo "Could not read a valid object ID from vault upload." >&2
  exit 3
fi
python -m pqcloud vault --store "$TMP/vault" list
python -m pqcloud vault --store "$TMP/vault" audit "$OID" -k 8
python -m pqcloud vault --store "$TMP/vault" download "$OID" -o "$TMP/vault-recovered.bin" \
  --as "$TMP/identities/bob.id" "${PQ_FLAG[@]}"
cmp "$TMP/payload.bin" "$TMP/vault-recovered.bin"
echo "PASS: cloud-vault upload, indexed Merkle audit, download, and full-file comparison."
echo "Demo completed. Temporary files and private keys are being removed."
