"""Exception hierarchy. Every failure path in PQ-Cloud raises one of these."""


class PQCloudError(Exception):
    """Base class for all PQ-Cloud errors."""


class PQUnavailableError(PQCloudError):
    """liboqs / liboqs-python is not installed, so post-quantum suites are unavailable."""


class FormatError(PQCloudError):
    """The container is malformed or uses an unknown version/suite."""


class IntegrityError(PQCloudError):
    """Ciphertext was modified, truncated, reordered or does not match the signed Merkle root."""


class AuthenticationError(PQCloudError):
    """The sender signature is missing, invalid, or from an unexpected identity."""


class NotRecipientError(PQCloudError):
    """The identity has no wrapped key in the key block (never shared, or revoked)."""


class PolicyError(PQCloudError):
    """The container violates the receiver's policy (e.g. downgrade to a non-PQ suite)."""
