from __future__ import annotations

import sys

import pytest

from purplenet import audit
from purplenet.errors import PurpleNetError
from purplenet.store import Store


def test_audit_chain_verifies_and_links_records(store):
    first = audit.append(store, 1, "actor", "test", "allowed", "fixture", None)
    second = audit.append(store, 2, "actor", "test", "denied", "fixture two", "run-1")
    assert first.sequence == 1
    assert second.sequence == 2
    assert second.previous_hash == first.record_hash
    assert audit.verify(store) == 2


def test_append_rejects_corrupt_or_incomplete_history_without_mutation(store):
    audit.append(store, 1, "actor", "test", "allowed", "fixture", None)
    path = store.root / "audit.jsonl"
    original = path.read_bytes()
    tampered = original.replace(b"fixture", b"Xixture", 1)
    for content in (tampered, original[:-1]):
        path.write_bytes(content)
        with pytest.raises(PurpleNetError):
            audit.verify(store)
        with pytest.raises(PurpleNetError):
            audit.append(store, 2, "actor", "test", "allowed", "next", None)
        assert path.read_bytes() == content


def test_audit_record_and_log_size_limits(store):
    with pytest.raises(PurpleNetError, match="byte limit"):
        audit.append(store, 1, "actor", "test", "allowed", "x" * audit.MAX_RECORD_BYTES, None)
    assert not (store.root / "audit.jsonl").exists()
    path = store.root / "audit.jsonl"
    path.write_bytes(b"")
    with path.open("wb") as file:
        file.truncate(audit.MAX_LOG_BYTES + 1)
    with pytest.raises(PurpleNetError, match="byte limit"):
        audit.verify(store)


def test_bounded_json_reads_and_path_traversal_do_not_modify_state(store):
    path = store.root / "runs" / "example.json"
    store.write_bytes(path, b"[1,2,3]")
    assert Store.read_json(path) == [1, 2, 3]
    traversal = store.root / "runs" / ".." / "escaped.json"
    with pytest.raises(PurpleNetError, match="normal path"):
        store.write_bytes(traversal, b"unsafe")
    assert not (store.root / "escaped.json").exists()
    oversized = store.root / "examples" / "oversized.json"
    oversized.write_bytes(b" " * 1_000_001)
    with pytest.raises(PurpleNetError, match="1 MiB"):
        Store.read_json(oversized)
    assert not list((store.root / "runs").glob("*.tmp"))


def test_duplicate_json_fields_are_rejected(store):
    path = store.root / "examples" / "duplicate.json"
    path.write_bytes(b'{"value":1,"value":2}')
    with pytest.raises(PurpleNetError, match="duplicate JSON field"):
        Store.read_json(path)
    with pytest.raises(ValueError, match="duplicate JSON field"):
        Store.read_json_line(b'{"value":1,"value":2}')
    path.write_bytes(b'{"value":NaN}')
    with pytest.raises(PurpleNetError, match="invalid JSON number"):
        Store.read_json(path)
    path.write_bytes('{"value":"café"}'.encode("utf-16"))
    with pytest.raises(PurpleNetError, match="utf-8"):
        Store.read_json(path)


@pytest.mark.skipif(sys.platform == "win32", reason="symlink behavior requires Unix privileges")
def test_symlinked_directory_lock_and_audit_are_rejected(store, tmp_path):
    outside = Store.init(tmp_path / "outside")
    (store.root / "redirect").symlink_to(outside.root, target_is_directory=True)
    with pytest.raises(PurpleNetError):
        store.write_bytes(store.root / "redirect" / "escaped.json", b"unsafe")
    assert not (outside.root / "escaped.json").exists()
    target = outside.root / "sentinel"
    target.write_bytes(b"unchanged")
    (store.root / ".lock").symlink_to(target)
    with pytest.raises(PurpleNetError):
        with store.lock():
            pass
    (store.root / ".lock").unlink()
    (store.root / "audit.jsonl").symlink_to(target)
    with pytest.raises(PurpleNetError):
        audit.append(store, 1, "actor", "test", "allowed", "fixture", None)
    assert target.read_bytes() == b"unchanged"
    (store.root / "reports").rmdir()
    (store.root / "reports").symlink_to(outside.root, target_is_directory=True)
    with pytest.raises(PurpleNetError):
        Store.init(store.root)
