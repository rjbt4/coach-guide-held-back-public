"""Durable storage: one optimistic-concurrency state document plus write-once evidence objects.

LocalStore  - a folder on disk (development).
BlobStore   - Azure Blob Storage through managed identity / DefaultAzureCredential (no keys).
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import threading

STATE = "state.json"


class StoreConflict(Exception):
    """The state changed since it was read (ETag mismatch)."""


class ImmutableViolation(Exception):
    """An attempt to replace existing evidence with different bytes."""


def _etag(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LocalStore:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def read_state(self):
        path = self.root / STATE
        if not path.exists():
            return None, None
        data = path.read_bytes()
        return json.loads(data), _etag(data)

    def write_state(self, state: dict, etag):
        data = json.dumps(state, indent=1, sort_keys=True).encode()
        path = self.root / STATE
        with self._lock:
            current = _etag(path.read_bytes()) if path.exists() else None
            if current != etag:
                raise StoreConflict("state changed")
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)
        return _etag(data)

    def put_immutable(self, name: str, data: bytes) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if path.exists():
                if path.read_bytes() != data:
                    raise ImmutableViolation(name)
                return
            path.write_bytes(data)

    def get(self, name: str) -> bytes:
        return (self.root / name).read_bytes()


class BlobStore:
    def __init__(self, account_url: str, container: str, credential=None):
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import BlobServiceClient
        service = BlobServiceClient(account_url, credential=credential or DefaultAzureCredential())
        self.container = service.get_container_client(container)

    def read_state(self):
        from azure.core.exceptions import ResourceNotFoundError
        try:
            blob = self.container.download_blob(STATE)
        except ResourceNotFoundError:
            return None, None
        return json.loads(blob.readall()), blob.properties.etag

    def write_state(self, state: dict, etag):
        from azure.core import MatchConditions
        from azure.core.exceptions import ResourceExistsError, ResourceModifiedError
        data = json.dumps(state, indent=1, sort_keys=True).encode()
        client = self.container.get_blob_client(STATE)
        try:
            if etag is None:
                result = client.upload_blob(data, overwrite=False)
            else:
                result = client.upload_blob(data, overwrite=True, etag=etag,
                                            match_condition=MatchConditions.IfNotModified)
        except (ResourceModifiedError, ResourceExistsError) as error:
            raise StoreConflict("state changed") from error
        return result["etag"]

    def put_immutable(self, name: str, data: bytes) -> None:
        from azure.core.exceptions import ResourceExistsError
        try:
            self.container.upload_blob(name, data, overwrite=False)
        except ResourceExistsError:
            if self.get(name) != data:
                raise ImmutableViolation(name)

    def get(self, name: str) -> bytes:
        return self.container.download_blob(name).readall()


def from_environment():
    url = os.environ.get("STORAGE_ACCOUNT_URL")
    if url:
        return BlobStore(url, os.environ.get("EVIDENCE_CONTAINER", "evidence"))
    default = pathlib.Path(__file__).resolve().parents[2] / ".local" / "data"   # <kit>/.local/data
    return LocalStore(os.environ.get("DATA_DIRECTORY", default))
