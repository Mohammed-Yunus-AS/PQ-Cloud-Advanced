"""Storage backends. The vault only ever hands them ciphertext and public metadata."""
from __future__ import annotations

import os
import shutil
import tempfile
from abc import ABC, abstractmethod


class Storage(ABC):
    @abstractmethod
    def put(self, key: str, data: bytes) -> None: ...
    @abstractmethod
    def put_file(self, key: str, path: str) -> None: ...
    @abstractmethod
    def get(self, key: str) -> bytes: ...
    @abstractmethod
    def get_file(self, key: str, path: str) -> None: ...
    @abstractmethod
    def get_range(self, key: str, start: int, length: int) -> bytes: ...
    @abstractmethod
    def size(self, key: str) -> int: ...
    @abstractmethod
    def exists(self, key: str) -> bool: ...
    @abstractmethod
    def delete(self, key: str) -> None: ...
    @abstractmethod
    def list(self, prefix: str = "") -> list[str]: ...


class LocalStorage(Storage):
    def __init__(self, root: str):
        self.root = os.path.realpath(os.path.abspath(root))
        os.makedirs(self.root, exist_ok=True)

    def _p(self, key: str) -> str:
        # Resolve symlinks as well as '..' components. This prevents a symlink
        # created inside the storage root from redirecting writes outside it.
        p = os.path.realpath(os.path.join(self.root, key))
        try:
            contained = os.path.commonpath((self.root, p)) == self.root
        except ValueError:  # different Windows drives
            contained = False
        if not contained:
            raise ValueError("path traversal or symlink escape")
        return p

    def _atomic_copy(self, source_path: str, destination: str) -> None:
        parent = os.path.dirname(destination)
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".pqcloud-write-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as dst, open(source_path, "rb") as src:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp, destination)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def put(self, key, data):
        p = self._p(key)
        parent = os.path.dirname(p)
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".pqcloud-write-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def put_file(self, key, path):
        p = self._p(key)
        self._atomic_copy(path, p)

    def get(self, key):
        with open(self._p(key), "rb") as f:
            return f.read()

    def get_file(self, key, path):
        shutil.copyfile(self._p(key), path)

    def get_range(self, key, start, length):
        with open(self._p(key), "rb") as f:
            f.seek(start)
            return f.read(length)

    def size(self, key):
        return os.path.getsize(self._p(key))

    def exists(self, key):
        return os.path.exists(self._p(key))

    def delete(self, key):
        p = self._p(key)
        if os.path.isdir(p):
            shutil.rmtree(p)
        elif os.path.exists(p):
            os.remove(p)

    def list(self, prefix=""):
        out = []
        for d, _, files in os.walk(self.root):
            for fn in files:
                k = os.path.relpath(os.path.join(d, fn), self.root).replace(os.sep, "/")
                if k.startswith(prefix):
                    out.append(k)
        return sorted(out)


class S3Storage(Storage):
    """S3 / MinIO / any S3-compatible service. Requires `boto3`."""

    @staticmethod
    def _is_not_found(exc) -> bool:
        response = getattr(exc, "response", None)
        if not isinstance(response, dict):
            return isinstance(exc, FileNotFoundError)
        error = response.get("Error", {})
        metadata = response.get("ResponseMetadata", {})
        return (error.get("Code") in {"NoSuchKey", "NoSuchBucket", "NotFound", "404"}
                or metadata.get("HTTPStatusCode") == 404)

    def __init__(self, bucket: str, client=None, prefix: str = "", **client_kwargs):
        if client is None:
            import boto3
            client = boto3.client("s3", **client_kwargs)   # endpoint_url=... for MinIO
        self.c, self.bucket, self.prefix = client, bucket, prefix

    def _k(self, key):
        return self.prefix + key

    def put(self, key, data):
        self.c.put_object(Bucket=self.bucket, Key=self._k(key), Body=data)

    def put_file(self, key, path):
        self.c.upload_file(path, self.bucket, self._k(key))

    def get(self, key):
        try:
            return self.c.get_object(Bucket=self.bucket, Key=self._k(key))["Body"].read()
        except Exception as exc:
            if self._is_not_found(exc):
                raise FileNotFoundError(key) from None
            raise

    def get_file(self, key, path):
        try:
            self.c.download_file(self.bucket, self._k(key), path)
        except Exception as exc:
            if self._is_not_found(exc):
                raise FileNotFoundError(key) from None
            raise

    def get_range(self, key, start, length):
        if start < 0 or length < 0:
            raise ValueError("range start and length must be non-negative")
        if length <= 0:
            return b""
        try:
            r = self.c.get_object(Bucket=self.bucket, Key=self._k(key), Range=f"bytes={start}-{start + length - 1}")
            return r["Body"].read()
        except Exception as exc:
            if self._is_not_found(exc):
                raise FileNotFoundError(key) from None
            raise

    def size(self, key):
        try:
            return self.c.head_object(Bucket=self.bucket, Key=self._k(key))["ContentLength"]
        except Exception as exc:
            if self._is_not_found(exc):
                raise FileNotFoundError(key) from None
            raise

    def exists(self, key):
        try:
            self.c.head_object(Bucket=self.bucket, Key=self._k(key))
            return True
        except Exception:
            return False

    def delete(self, key):
        for k in self.list(key):
            self.c.delete_object(Bucket=self.bucket, Key=self._k(k))

    def list(self, prefix=""):
        out, token = [], None
        while True:
            kw = dict(Bucket=self.bucket, Prefix=self._k(prefix))
            if token:
                kw["ContinuationToken"] = token
            r = self.c.list_objects_v2(**kw)
            out += [o["Key"][len(self.prefix):] for o in r.get("Contents", [])]
            if not r.get("IsTruncated"):
                return sorted(out)
            token = r["NextContinuationToken"]
