"""
Cryptographically chained append-only audit logger.
Guarantees tamper-evidence for all analyst sign-off transitions and enterprise dispatches.
"""

from __future__ import annotations
import os
import json
import uuid
import hashlib
import threading
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timezone

from .models import AuditEvent, ReviewState


GENESIS_HASH = "0" * 64


def canonical_hash(obj: Any) -> str:
    """Compute deterministic SHA-256 hash of a JSON-serializable object."""
    canonical_str = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


class AuditLogger:
    """
    Append-only audit ledger with cryptographic SHA-256 hash chaining.
    Every event contains the hash of the preceding event, preventing unauthorized modification,
    deletion, or insertion of audit entries.
    """

    def __init__(self, log_path: Optional[str] = None):
        if log_path:
            self.log_path = log_path
        else:
            default_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs")
            self.log_path = os.getenv("DISPATCH_AUDIT_LOG_PATH", os.path.join(default_dir, "dispatch_audit.jsonl"))

        os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
        self._lock = threading.RLock()

    def _get_last_event(self) -> Optional[AuditEvent]:
        """Read and parse the final event in the log file, if any exists."""
        if not os.path.exists(self.log_path):
            return None
        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
            if not lines:
                return None
            try:
                return AuditEvent.model_validate_json(lines[-1])
            except Exception:
                return None

    def record_event(
        self,
        item_id: str,
        event_type: str,
        to_state: ReviewState,
        from_state: Optional[ReviewState] = None,
        analyst_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> AuditEvent:
        """
        Record a new state transition or dispatch event in the hash chain.
        """
        details_payload = details or {}
        now_iso = datetime.now(timezone.utc).isoformat()
        event_id = f"EVT-{int(datetime.now(timezone.utc).timestamp())}-{uuid.uuid4().hex[:6].upper()}"

        with self._lock:
            # 1. Determine previous event hash
            last_event = self._get_last_event()
            previous_hash = last_event.current_event_hash if last_event else GENESIS_HASH

            # 2. Compute canonical payload hash
            payload_hash = canonical_hash({
                "item_id": item_id,
                "event_type": event_type,
                "from_state": from_state.value if from_state else None,
                "to_state": to_state.value,
                "analyst_id": analyst_id,
                "details": details_payload
            })

            # 3. Compute chained current event hash
            chained_input = f"{previous_hash}|{payload_hash}|{now_iso}|{item_id}|{to_state.value}"
            current_hash = hashlib.sha256(chained_input.encode("utf-8")).hexdigest()

            event = AuditEvent(
                event_id=event_id,
                timestamp=now_iso,
                item_id=item_id,
                event_type=event_type,  # type: ignore[arg-type]
                from_state=from_state,
                to_state=to_state,
                analyst_id=analyst_id,
                details=details_payload,
                payload_hash=payload_hash,
                previous_event_hash=previous_hash,
                current_event_hash=current_hash
            )

            # 4. Thread-safe append
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(event.model_dump_json() + "\n")
                f.flush()

            return event

    def get_events(
        self,
        item_id: Optional[str] = None,
        limit: int = 100
    ) -> List[AuditEvent]:
        """Query historical audit events in chronological order."""
        if not os.path.exists(self.log_path):
            return []

        events: List[AuditEvent] = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    ev = AuditEvent.model_validate_json(line_str)
                    if item_id is None or ev.item_id == item_id:
                        events.append(ev)
                except Exception:
                    continue

        return events[-limit:]

    def verify_integrity(self) -> Tuple[bool, Optional[str]]:
        """
        Cryptographically verify the entire audit log chain.
        Detects any unauthorized modification, deletion, or insertion of audit lines.
        Returns:
            (True, None) if the hash chain is 100% valid.
            (False, error_description) if tampering is detected.
        """
        with self._lock:
            if not os.path.exists(self.log_path):
                return True, None

            expected_prev_hash = GENESIS_HASH
            line_num = 0

            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line_str = line.strip()
                    if not line_str:
                        continue
                    line_num += 1
                    try:
                        ev = AuditEvent.model_validate_json(line_str)
                    except Exception as e:
                        return False, f"Malformed JSON at audit line {line_num}: {e}"

                    # 1. Verify previous hash chaining
                    if ev.previous_event_hash != expected_prev_hash:
                        return False, (
                            f"Hash chain broken at line {line_num} (Event {ev.event_id}): "
                            f"expected prev_hash {expected_prev_hash[:12]}..., got {ev.previous_event_hash[:12]}..."
                        )

                    # 2. Verify payload hash integrity
                    recomputed_payload_hash = canonical_hash({
                        "item_id": ev.item_id,
                        "event_type": ev.event_type,
                        "from_state": ev.from_state.value if ev.from_state else None,
                        "to_state": ev.to_state.value,
                        "analyst_id": ev.analyst_id,
                        "details": ev.details
                    })
                    if ev.payload_hash != recomputed_payload_hash:
                        return False, f"Payload hash mismatch at line {line_num} (Event {ev.event_id})"

                    # 3. Verify current event hash
                    chained_input = f"{ev.previous_event_hash}|{ev.payload_hash}|{ev.timestamp}|{ev.item_id}|{ev.to_state.value}"
                    recomputed_current_hash = hashlib.sha256(chained_input.encode("utf-8")).hexdigest()
                    if ev.current_event_hash != recomputed_current_hash:
                        return False, f"Chained signature mismatch at line {line_num} (Event {ev.event_id})"

                    expected_prev_hash = ev.current_event_hash

            return True, None
