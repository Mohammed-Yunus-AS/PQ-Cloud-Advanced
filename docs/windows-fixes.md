# Windows fixes (0.2.1)

This update addresses two Windows-specific issues found during a Windows 11 / Python 3.12 run:

1. `tests/test_core.py::test_identity_file_roundtrip` checked POSIX `0o600` mode bits on every OS. Windows reports `st_mode` differently because effective permissions are ACL-based. The round-trip and wrong-passphrase checks still run on Windows; the POSIX mode-bit assertion is now limited to POSIX.
2. `scripts/demo_cli.ps1` passed flags like `-o` directly to a PowerShell function that captured remaining arguments. PowerShell attempted to bind `-o` as one of its own common parameters. The wrapper now accepts an explicit `-CliArgs @(...)` array and splats that array to `python -m pqcloud`.

These are compatibility fixes, not changes to the cryptographic protocol. The demo deliberately uses `ECC-AESGCM` and therefore validates the classical workflow only; it does not validate the native post-quantum implementation.

**Windows permissions caveat:** `os.chmod(path, 0o600)` does not provide the same Unix permission semantics on Windows. This test fix does not claim that private-key file ACLs have been hardened. For real deployments, store identity files in a user-restricted directory and configure/verify Windows ACLs explicitly. The private identity is also passphrase-encrypted, but encryption is not a substitute for appropriate filesystem access controls.
