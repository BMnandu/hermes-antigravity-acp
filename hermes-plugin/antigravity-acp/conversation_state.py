"""Conversation state that outlives individual Hermes provider client objects.

Hermes is free to rebuild an ``AIAgent`` or request-scoped provider client when
its tool/config signature changes, after an interrupt, or during plugin reload.
The native Antigravity ACP session is a conversation resource, not a transport
client resource, so its resume metadata must survive those rebuilds.

The registry keeps a process-wide cache and a small 0600 JSON checkpoint. It
stores ACP session/frontier metadata; the aggregate ``usage_totals`` and
``usage_drop_counters`` blocks in the same file are owned by the shared
``parked/usage_store.py`` module (issue #124) and this registry only carries
them forward across state saves. Usage totals contain no prompts, commands,
paths, or raw native ACP session IDs; the native identifier is stored only as
a hash. OAuth/access tokens and provider credentials are never persisted. A
stale/moved ACP session is harmless: ``session/resume`` will fail and the
caller performs one hardened full replay before replacing the checkpoint with
the new session.
"""

from __future__ import annotations

import logging
import math
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .parked import usage_store as _usage_store
from .parked.usage_store import (
    STATE_VERSION as _STATE_VERSION,
    cross_process_lock as _cross_process_lock,
    read_payload as _shared_read_payload,
    state_path as _state_path,
    store_lock as _STORE_LOCK,
    write_payload as _shared_write_payload,
)

logger = logging.getLogger(__name__)

_DEFAULT_TTL_SECONDS = 24 * 60 * 60
_DEFAULT_MAX_ENTRIES = 512


@dataclass(frozen=True)
class ACPConversationState:
    session_id: str
    context_fingerprint: str
    request_fingerprints: tuple[str, ...]
    response_fingerprint: str
    updated_at: float
    # Client-estimated native session size (tokens).  The ACP v1 protocol never
    # reports usage, so the plugin tracks its own conservative estimate and
    # rotates the session proactively before the effective native-session cap.
    # That cap starts from the model ceiling and may be lowered by durable
    # server/inferred observations in native_limit_state.py.
    native_tokens: int = 0
    # Fingerprint only: when the last native request was permission-denied,
    # retain the user objective's identity for one safe continuation/replay.
    # The objective text remains in Hermes' request history and is never written
    # to this checkpoint.
    denied_request_fingerprint: str = ""
    # ACP resume responses may omit model metadata; preserve the model actually
    # active for this native session so later completions remain attributable.
    effective_model: str = ""


def _positive_int_env(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def _decode_state(raw: object) -> ACPConversationState | None:
    if not isinstance(raw, dict):
        return None
    try:
        session_id = str(raw.get("session_id") or "").strip()
        context_fingerprint = str(raw.get("context_fingerprint") or "").strip()
        response_fingerprint = str(raw.get("response_fingerprint") or "").strip()
        fingerprints_raw = raw.get("request_fingerprints") or []
        request_fingerprints = tuple(str(item) for item in fingerprints_raw)
        updated_at = float(raw.get("updated_at") or 0)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: a stored int beyond float range (e.g. 10**400) or
        # JSON Infinity into int(); a malformed record must not poison the
        # whole registry decode.
        return None
    if (
        not session_id
        or not context_fingerprint
        or not response_fingerprint
        or not updated_at
        or not math.isfinite(updated_at)
    ):
        return None
    try:
        native_tokens = int(raw.get("native_tokens") or 0)
    except (TypeError, ValueError, OverflowError):
        native_tokens = 0
    denied_request_fingerprint = str(raw.get("denied_request_fingerprint") or "")
    effective_model = str(raw.get("effective_model") or "").strip()
    return ACPConversationState(
        session_id=session_id,
        context_fingerprint=context_fingerprint,
        request_fingerprints=request_fingerprints,
        response_fingerprint=response_fingerprint,
        updated_at=updated_at,
        native_tokens=max(0, native_tokens),
        denied_request_fingerprint=denied_request_fingerprint,
        effective_model=effective_model,
    )


class ConversationStateRegistry:
    """Shared ACP state with atomic, bounded disk persistence.

    Issue #124: the durable usage writer (``add_usage_delta``,
    ``note_usage_frame``) and the store's path/lock/IO primitives live in the
    shared ``parked/usage_store.py`` so BOTH engines write one contract.  The
    methods below are delegation points kept as the registry API; the store's
    module-level ``store_lock`` is also this registry's lock so state saves
    and usage writes serialize in-process on every platform (flock alone does
    not serialize threads where it is unavailable).
    """

    def __init__(self) -> None:
        self._lock = _STORE_LOCK
        self._memory: dict[str, dict[str, ACPConversationState]] = {}
        self._loaded_paths: set[str] = set()

    @staticmethod
    def _path_key(path: Path) -> str:
        return str(path.expanduser().resolve())

    @staticmethod
    def _ttl_seconds() -> int:
        return _positive_int_env(
            "HERMES_ANTIGRAVITY_ACP_STATE_TTL_SECONDS", _DEFAULT_TTL_SECONDS
        )

    @staticmethod
    def _max_entries() -> int:
        return _positive_int_env(
            "HERMES_ANTIGRAVITY_ACP_STATE_MAX_ENTRIES", _DEFAULT_MAX_ENTRIES
        )

    def _purge(self, states: dict[str, ACPConversationState], now: float) -> bool:
        changed = False
        cutoff = now - self._ttl_seconds()
        for key in [key for key, state in states.items() if state.updated_at < cutoff]:
            states.pop(key, None)
            changed = True
        max_entries = self._max_entries()
        if len(states) > max_entries:
            oldest = sorted(states.items(), key=lambda item: item[1].updated_at)
            for key, _ in oldest[: len(states) - max_entries]:
                states.pop(key, None)
                changed = True
        return changed

    @staticmethod
    def _read_payload(path: Path) -> dict[str, Any]:
        return _shared_read_payload(path)

    @staticmethod
    def _read_file(path: Path) -> dict[str, ACPConversationState]:
        payload = ConversationStateRegistry._read_payload(path)
        raw_states = payload["states"]
        decoded: dict[str, ACPConversationState] = {}
        for key, raw in raw_states.items():
            state = _decode_state(raw)
            if state is not None:
                decoded[str(key)] = state
        return decoded

    @staticmethod
    def _write_payload(path: Path, payload: dict[str, Any]) -> None:
        _shared_write_payload(path, payload)

    @staticmethod
    def _write_file(
        path: Path,
        states: dict[str, ACPConversationState],
        usage_totals: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        existing = ConversationStateRegistry._read_payload(path)
        if usage_totals is None:
            usage_totals = existing.get("usage_totals", {})
        payload: dict[str, Any] = {
            "version": _STATE_VERSION,
            "states": {
                key: {
                    **asdict(state),
                    "request_fingerprints": list(state.request_fingerprints),
                }
                for key, state in states.items()
            },
        }
        if usage_totals:
            payload["usage_totals"] = usage_totals
        # A state save must not erase diagnostic counters written by
        # note_usage_frame between this read and the rename (historical reference follow-up).
        counters = existing.get("usage_drop_counters")
        if isinstance(counters, dict) and counters:
            payload["usage_drop_counters"] = counters
        ConversationStateRegistry._write_payload(path, payload)

    def add_usage_delta(
        self,
        hermes_session_id: str,
        *,
        model: str,
        used: int | float,
        native_session_id_hash: str,
    ) -> None:
        """Atomically add one observed ACP usage delta for an explicit Hermes session.

        Delegation to the single-owner writer in ``parked/usage_store.py``
        (issue #124); kept as the registry API for the Replay engine's
        ``_capture_usage_delta`` and existing callers.
        """
        _usage_store.add_usage_delta(
            hermes_session_id,
            model=model,
            used=used,
            native_session_id_hash=native_session_id_hash,
        )

    def note_usage_frame(self, key: str) -> None:
        """Persist one usage_update frame decision for fleet diagnostics.

        Delegation to the single-owner writer in ``parked/usage_store.py``
        (issue #124).  Counters live additively beside ``usage_totals`` in the
        same store; a counter write failure never breaks the response path.
        """
        _usage_store.note_usage_frame(key)

    def _ensure_loaded(self, path: Path, path_key: str) -> dict[str, ACPConversationState]:
        states = self._memory.setdefault(path_key, {})
        if path_key not in self._loaded_paths:
            disk = self._read_file(path)
            states.update(disk)
            self._purge(states, time.time())
            self._loaded_paths.add(path_key)
        return states

    def get(self, affinity_key: str) -> ACPConversationState | None:
        if not affinity_key:
            return None
        path = _state_path()
        path_key = self._path_key(path)
        with self._lock:
            states = self._ensure_loaded(path, path_key)
            # Atomic replace makes lock-free reads safe.  Refresh the one requested
            # key from disk so a sibling gateway/process can advance the native ACP
            # frontier without this process serving a stale session id forever.
            disk_state = self._read_file(path).get(affinity_key)
            state = states.get(affinity_key)
            if disk_state is not None and (state is None or disk_state.updated_at > state.updated_at):
                states[affinity_key] = state = disk_state
            if state is None:
                return None
            if state.updated_at < time.time() - self._ttl_seconds():
                states.pop(affinity_key, None)
                try:
                    with _cross_process_lock(path):
                        disk = self._read_file(path)
                        disk.pop(affinity_key, None)
                        self._purge(disk, time.time())
                        self._write_file(path, disk)
                except OSError as exc:
                    logger.debug("Could not prune stale Antigravity ACP state %s: %s", path, exc)
                return None
            return state

    def put(self, affinity_key: str, state: ACPConversationState) -> None:
        if not affinity_key:
            return
        path = _state_path()
        path_key = self._path_key(path)
        with self._lock:
            # Conversation continuity must never depend on checkpoint I/O: publish
            # process-wide memory first, then persist best-effort.
            states = self._ensure_loaded(path, path_key)
            states[affinity_key] = state
            self._purge(states, time.time())
            try:
                with _cross_process_lock(path):
                    # Merge with the latest disk snapshot so another gateway/process
                    # cannot lose unrelated entries via last-writer-wins replacement.
                    disk = self._read_file(path)
                    existing = disk.get(affinity_key)
                    if existing is None or state.updated_at >= existing.updated_at:
                        disk[affinity_key] = state
                    self._purge(disk, time.time())
                    self._write_file(path, disk)
                    self._memory[path_key].update(disk)
            except OSError as exc:
                logger.warning(
                    "Antigravity ACP continuation checkpoint write failed for %s; "
                    "continuing with process-local state: %s", path, exc,
                )

    def delete(self, affinity_key: str) -> None:
        if not affinity_key:
            return
        path = _state_path()
        path_key = self._path_key(path)
        with self._lock:
            self._ensure_loaded(path, path_key).pop(affinity_key, None)
            try:
                with _cross_process_lock(path):
                    disk = self._read_file(path)
                    disk.pop(affinity_key, None)
                    self._purge(disk, time.time())
                    self._write_file(path, disk)
            except OSError as exc:
                logger.debug("Could not delete Antigravity ACP checkpoint %s: %s", path, exc)


conversation_registry = ConversationStateRegistry()
