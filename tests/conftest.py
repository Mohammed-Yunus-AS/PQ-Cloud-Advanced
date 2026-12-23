import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqcloud import keys  # noqa: E402
from pqcloud.primitives import pq_available  # noqa: E402

needs_pq = pytest.mark.skipif(not pq_available(), reason="liboqs not installed")


@pytest.fixture(scope="session")
def alice():
    return keys.generate_identity("alice", pq=pq_available())


@pytest.fixture(scope="session")
def bob():
    return keys.generate_identity("bob", pq=pq_available())


@pytest.fixture(scope="session")
def carol():
    return keys.generate_identity("carol", pq=pq_available())


SUITES = ["ECC-AESGCM", "ECC-CHACHA"] + (["PQH-AESGCM", "PQH-CHACHA"] if pq_available() else [])
