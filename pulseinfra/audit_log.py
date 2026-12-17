"""Layer 5: Gzipped Config Snapshots & Disk-Persisted SHA-256 Hash Chain."""
from __future__ import annotations

import copy
import gzip
import hashlib
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from pulseinfra.models import AuditEvent, ConfigSnapshot, NodeId
from pulseinfra.sandbox import SandboxBackend

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

LOGGER = logging.getLogger(__name__)
SNAPSHOT_ID_RE = re.compile(r"^snap-[0-9a-f]{8}$")
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024

_PATH_LOCKS: dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _get_path_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


class FileLock:
    """Cross-thread and cross-process advisory lock using a dedicated lockfile at offset 0."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._thread_lock = _get_path_lock(lock_path)
        self._fh: Any = None

    def __enter__(self) -> "FileLock":
        self._thread_lock.acquire()
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.lock_path, "a+b")
            self._fh.seek(0)
            if self._fh.tell() == 0 and os.fstat(self._fh.fileno()).st_size == 0:
                self._fh.write(b"\0")
                self._fh.flush()
            self._fh.seek(0)
            if sys.platform == "win32":
                for attempt in range(4):
                    try:
                        self._fh.seek(0)
                        msvcrt.locking(self._fh.fileno(), msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        if attempt == 3:
                            raise
                        time.sleep(0.05 * (2**attempt))
            else:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        except Exception:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
            self._thread_lock.release()
            raise
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        del exc_type, exc_val, exc_tb
        try:
            if self._fh is not None:
                self._fh.seek(0)
                if sys.platform == "win32":
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
                self._fh.close()
                self._fh = None
        finally:
            self._thread_lock.release()


def _snapshot_payload_bytes(snap: ConfigSnapshot) -> bytes:
    return json.dumps(
        {
            "snapshot_id": snap.snapshot_id,
            "node_id": snap.node_id.value,
            "created_at_utc": snap.created_at_utc,
            "files": snap.files,
            "services": snap.services,
            "ports": {str(k): v for k, v in snap.ports.items()},
            "disk_used_mb": snap.disk_used_mb,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _safe_decompress_gzip(data: bytes) -> bytes:
    with gzip.GzipFile(fileobj=__import__("io").BytesIO(data), mode="rb") as gz:
        out = gz.read(MAX_DECOMPRESSED_BYTES + 1)
    if len(out) > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"Compressed snapshot exceeds {MAX_DECOMPRESSED_BYTES} byte limit")
    return out


class AuditLedger:
    """Append-only SHA-256 hash-chained ledger with verified gzipped snapshots."""

    GENESIS_HASH = "0" * 64

    def __init__(self, storage_dir: str | Path | None = ".pulseinfra_state") -> None:
        self.events: list[AuditEvent] = []
        self.snapshots: dict[str, ConfigSnapshot] = {}
        self.snapshot_order: list[str] = []
        self.corrupt_state_errors: list[str] = []
        self.storage_dir: Path | None = Path(storage_dir) if storage_dir is not None else None
        self._lock = threading.Lock()
        if self.storage_dir is not None:
            self.events_path = self.storage_dir / "events.jsonl"
            self.snapshots_dir = self.storage_dir / "snapshots"
            self.lock_path = self.storage_dir / ".ledger.lock"
            self.snapshots_dir.mkdir(parents=True, exist_ok=True)
            self._load_from_disk()

    def _load_from_disk(self) -> None:
        if self.storage_dir is None:
            return
        if self.events_path.exists():
            for line_no, line in enumerate(self.events_path.read_text(encoding="utf-8").splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                    self.events.append(
                        AuditEvent(
                            seq=int(raw["seq"]),
                            timestamp_utc=str(raw["timestamp_utc"]),
                            node_id=str(raw["node_id"]),
                            phase=str(raw["phase"]),
                            action=str(raw["action"]),
                            details=dict(raw["details"]),
                            prev_hash=str(raw["prev_hash"]),
                            entry_hash=str(raw["entry_hash"]),
                        )
                    )
                except Exception as exc:
                    err = f"Corrupt audit line {line_no}: {exc}"
                    LOGGER.warning(err)
                    self.corrupt_state_errors.append(err)

        for snap_file in sorted(self.snapshots_dir.glob("*.json.gz")):
            stem_id = snap_file.name.removesuffix(".json.gz")
            if not SNAPSHOT_ID_RE.match(stem_id):
                self.corrupt_state_errors.append(f"Rejected unexpected snapshot filename: {snap_file.name}")
                continue
            try:
                raw_snap = json.loads(_safe_decompress_gzip(snap_file.read_bytes()).decode("utf-8"))
                snap = ConfigSnapshot(
                    snapshot_id=stem_id,
                    node_id=NodeId(raw_snap["node_id"]),
                    created_at_utc=str(raw_snap["created_at_utc"]),
                    files={str(k): str(v) for k, v in raw_snap["files"].items()},
                    services={str(k): bool(v) for k, v in raw_snap["services"].items()},
                    ports={int(k): bool(v) for k, v in raw_snap["ports"].items()},
                    disk_used_mb=float(raw_snap["disk_used_mb"]),
                    payload_sha256=str(raw_snap.get("payload_sha256", "")),
                )
                self.snapshots[snap.snapshot_id] = snap
                self.snapshot_order.append(snap.snapshot_id)
            except Exception as exc:
                err = f"Corrupt snapshot {snap_file.name}: {exc}"
                LOGGER.warning(err)
                self.corrupt_state_errors.append(err)

    def _persist_event(self, evt: AuditEvent) -> None:
        if self.storage_dir is None:
            return
        line = json.dumps(evt.__dict__, sort_keys=True, separators=(",", ":")) + "\n"
        with open(self.events_path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def _persist_snapshot(self, snap: ConfigSnapshot) -> str:
        payload = _snapshot_payload_bytes(snap)
        digest = hashlib.sha256(payload).hexdigest()
        if self.storage_dir is None:
            return digest
        if not SNAPSHOT_ID_RE.match(snap.snapshot_id):
            raise ValueError(f"Invalid snapshot ID: {snap.snapshot_id}")
        wrapped = json.loads(payload.decode("utf-8"))
        wrapped["payload_sha256"] = digest
        raw = json.dumps(wrapped, sort_keys=True, separators=(",", ":")).encode("utf-8")
        target = self.snapshots_dir / f"{snap.snapshot_id}.json.gz"
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(gzip.compress(raw, compresslevel=6))
        tmp.replace(target)
        return digest

    @staticmethod
    def _compute_hash(
        seq: int,
        ts: str,
        node_id: str,
        phase: str,
        action: str,
        details: dict[str, Any],
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "seq": seq,
                "timestamp_utc": ts,
                "node_id": node_id,
                "phase": phase,
                "action": action,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def record(self, node_id: str, phase: str, action: str, details: dict[str, Any]) -> AuditEvent:
        """Atomically persist and append a hash-chained audit event."""
        details_copy = copy.deepcopy(details)
        if self.storage_dir is not None:
            with FileLock(self.lock_path):
                return self._record_locked(node_id, phase, action, details_copy)
        with self._lock:
            return self._record_locked(node_id, phase, action, details_copy)

    def _sync_events_from_disk_locked(self) -> None:
        if self.storage_dir is None or not self.events_path.exists():
            return
        disk_lines = [ln for ln in self.events_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(disk_lines) <= len(self.events):
            return
        for line in disk_lines[len(self.events) :]:
            raw = json.loads(line)
            self.events.append(
                AuditEvent(
                    seq=int(raw["seq"]),
                    timestamp_utc=str(raw["timestamp_utc"]),
                    node_id=str(raw["node_id"]),
                    phase=str(raw["phase"]),
                    action=str(raw["action"]),
                    details=dict(raw["details"]),
                    prev_hash=str(raw["prev_hash"]),
                    entry_hash=str(raw["entry_hash"]),
                )
            )

    def _record_locked(self, node_id: str, phase: str, action: str, details: dict[str, Any]) -> AuditEvent:
        self._sync_events_from_disk_locked()
        seq = len(self.events)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        prev_hash = self.events[-1].entry_hash if self.events else self.GENESIS_HASH
        entry_hash = self._compute_hash(seq, ts, node_id, phase, action, details, prev_hash)
        evt = AuditEvent(
            seq=seq,
            timestamp_utc=ts,
            node_id=node_id,
            phase=phase,
            action=action,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._persist_event(evt)
        self.events.append(evt)
        return evt

    def verify_chain(self) -> tuple[bool, str]:
        """Verify contiguous sequence numbers, hash links, and disk parity."""
        if self.corrupt_state_errors:
            return False, f"Corrupt state detected: {self.corrupt_state_errors[0]}"
        expected_prev = self.GENESIS_HASH
        for expected_seq, evt in enumerate(self.events):
            if evt.seq != expected_seq:
                return False, f"Sequence gap/mismatch at index={expected_seq} (found seq={evt.seq})"
            if evt.prev_hash != expected_prev:
                return False, f"Broken prev_hash link at seq={evt.seq}"
            recomputed = self._compute_hash(
                evt.seq,
                evt.timestamp_utc,
                evt.node_id,
                evt.phase,
                evt.action,
                evt.details,
                evt.prev_hash,
            )
            if evt.entry_hash != recomputed:
                return False, f"Tampered payload hash mismatch at seq={evt.seq}"
            expected_prev = evt.entry_hash

        if self.storage_dir is not None and self.events_path.exists():
            disk_lines = [ln for ln in self.events_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if len(disk_lines) != len(self.events):
                return False, f"Disk/memory event count mismatch (disk={len(disk_lines)}, memory={len(self.events)})"
            for idx, line in enumerate(disk_lines):
                raw = json.loads(line)
                disk_hash = self._compute_hash(
                    int(raw["seq"]),
                    str(raw["timestamp_utc"]),
                    str(raw["node_id"]),
                    str(raw["phase"]),
                    str(raw["action"]),
                    dict(raw["details"]),
                    str(raw["prev_hash"]),
                )
                if raw.get("entry_hash") != disk_hash or disk_hash != self.events[idx].entry_hash:
                    return False, f"On-disk log tampered at seq={idx}"
        elif self.storage_dir is not None and self.events:
            return False, "Audit log file missing or truncated on disk"

        return True, f"Verified {len(self.events)} immutable blocks"

    def _expected_snapshot_digest(self, snapshot_id: str) -> str:
        for evt in reversed(self.events):
            if evt.action == "SNAPSHOT_CREATED" and evt.details.get("snapshot_id") == snapshot_id:
                return str(evt.details.get("payload_sha256", ""))
        return ""

    def take_snapshot(self, sandbox: SandboxBackend, node_id: NodeId) -> ConfigSnapshot:
        """Capture, hash, persist, and audit a pre-remediation config snapshot."""
        snap_id = f"snap-{uuid.uuid4().hex[:8]}"
        raw_snap = sandbox.capture_snapshot(snap_id, node_id)
        digest = self._persist_snapshot(raw_snap)
        snap = ConfigSnapshot(
            snapshot_id=raw_snap.snapshot_id,
            node_id=raw_snap.node_id,
            created_at_utc=raw_snap.created_at_utc,
            files=raw_snap.files,
            services=raw_snap.services,
            ports=raw_snap.ports,
            disk_used_mb=raw_snap.disk_used_mb,
            payload_sha256=digest,
        )
        self.snapshots[snap_id] = snap
        self.snapshot_order.append(snap_id)
        self.record(
            node_id.value,
            "SNAPSHOTTING",
            "SNAPSHOT_CREATED",
            {"snapshot_id": snap_id, "payload_sha256": digest},
        )
        return snap

    def rollback(self, sandbox: SandboxBackend, snapshot_id: str) -> ConfigSnapshot:
        """Verify snapshot digest and restore sandbox state."""
        snap = self.snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown snapshot ID: {snapshot_id}")
        computed = hashlib.sha256(_snapshot_payload_bytes(snap)).hexdigest()
        expected = self._expected_snapshot_digest(snapshot_id)
        if expected and computed != expected:
            self.record(snap.node_id.value, "ROLLING_BACK", "SNAPSHOT_RESTORE_FAILED", {"snapshot_id": snapshot_id, "reason": "sha256_mismatch"})
            raise ValueError(f"Snapshot integrity check failed for {snapshot_id}")
        try:
            sandbox.restore_snapshot(snap)
        except Exception as exc:
            self.record(snap.node_id.value, "ROLLING_BACK", "SNAPSHOT_RESTORE_FAILED", {"snapshot_id": snapshot_id, "reason": str(exc)})
            raise
        self.record(snap.node_id.value, "ROLLING_BACK", "SNAPSHOT_RESTORED", {"snapshot_id": snapshot_id})
        return snap

    def clear(self) -> None:
        """Clear ledger memory and persisted demo state files."""
        with self._lock:
            self.events.clear()
            self.snapshots.clear()
            self.snapshot_order.clear()
            self.corrupt_state_errors.clear()
            if self.storage_dir is not None:
                if self.events_path.exists():
                    self.events_path.unlink()
                for sf in self.snapshots_dir.glob("*.json.gz"):
                    sf.unlink()
