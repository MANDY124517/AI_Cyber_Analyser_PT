"""
Offline / Mock Dispatch Connector.
Generates structured dispatch bundles locally on the filesystem without external network calls.
Guarantees 100% zero-config operation for testing and air-gapped environments.
"""

from __future__ import annotations
import os
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .base import BaseDispatchConnector
from ..models import SignoffRecord, DispatchReceipt, DispatchTarget


class MockDispatchConnector(BaseDispatchConnector):
    """Local file-based mock dispatcher."""

    target = DispatchTarget.MOCK_EXPORT

    def __init__(self, export_dir: Optional[str] = None):
        if export_dir:
            self.export_dir = export_dir
        else:
            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
            self.export_dir = os.path.join(root_dir, "logs", "dispatches")
        os.makedirs(self.export_dir, exist_ok=True)

    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        target_name = kwargs.get("simulated_target", "MOCK_EXPORT")
        receipt_id = f"MOCK-{target_name}-{record.item_id}"
        now_iso = datetime.now(timezone.utc).isoformat()

        bundle = {
            "receipt_id": receipt_id,
            "simulated_target": target_name,
            "item_id": record.item_id,
            "item_type": record.item_type.value,
            "title": record.title,
            "severity": record.severity,
            "current_state": record.current_state.value,
            "analyst_id": record.analyst_id,
            "analyst_notes": record.analyst_notes,
            "effective_remediation": record.effective_remediation,
            "edit_distance_ratio": record.edit_distance_ratio,
            "context_metadata": record.context_metadata,
            "dry_run": dry_run,
            "dispatched_at": now_iso
        }

        # Write to JSON file
        out_file = os.path.join(self.export_dir, f"{target_name.lower()}_{record.item_id}.json")
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)

        return DispatchReceipt(
            target=self.target,
            external_id=receipt_id,
            url=f"file:///{os.path.abspath(out_file).replace(os.sep, '/')}",
            dispatched_at=now_iso,
            dispatched_by=record.analyst_id or "system",
            status="DRY_RUN" if dry_run else "SUCCESS",
            response_metadata={"export_path": out_file, "bundle": bundle}
        )
