#!/usr/bin/env bash
# Builds liboqs (Open Quantum Safe) with only the NIST algorithms PQ-Cloud uses, then prints the env vars to set.
# Needs: git, a C compiler, cmake, ninja (pip install cmake ninja).
set -euo pipefail
PREFIX="${1:-$HOME/oqs-install}"
git clone --depth 1 --branch 0.14.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs-src
cmake -GNinja -S /tmp/liboqs-src -B /tmp/liboqs-src/build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_PREFIX="$PREFIX"
ninja -C /tmp/liboqs-src/build install
echo "Add to your shell profile:"
echo "  export OQS_INSTALL_PATH=$PREFIX"
echo "  export LD_LIBRARY_PATH=$PREFIX/lib:\${LD_LIBRARY_PATH:-}"
