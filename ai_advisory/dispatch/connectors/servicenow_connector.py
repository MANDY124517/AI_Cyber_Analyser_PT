"""
ServiceNow SecOps Incident Dispatch Connector.
Publishes approved security advisory proposals into ServiceNow Security Incident Response (SIR) or standard Incident table.
"""

from __future__ import annotations
import os
import logging
from typing import Any, Dict, Optional
from datetime import datetime, timezone
import httpx

from .base import BaseDispatchConnector
from .mock_connector import MockDispatchConnector
from ..models import SignoffRecord, DispatchReceipt, DispatchTarget

logger = logging.getLogger("ai_advisory.dispatch.servicenow")


class ServiceNowDispatchConnector(BaseDispatchConnector):
    """Connector for ServiceNow Table API (sn_si_incident or incident)."""

    target = DispatchTarget.SERVICENOW

    def __init__(
        self,
        instance: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        table: Optional[str] = None
    ):
        raw_instance = instance or os.getenv("SERVICENOW_INSTANCE", "")
        if raw_instance and not raw_instance.startswith("http"):
            self.base_url = f"https://{raw_instance}.service-now.com"
        else:
            self.base_url = raw_instance.rstrip("/")

        self.username = username or os.getenv("SERVICENOW_USER", "")
        self.password = password or os.getenv("SERVICENOW_PASSWORD", "")
        self.table = table or os.getenv("SERVICENOW_TABLE", "sn_si_incident")

    def _map_urgency_impact(self, severity: str) -> tuple[str, str]:
        """Map security severity to ServiceNow Urgency and Impact integers (1=High, 3=Low)."""
        sev = severity.upper()
        if sev == "CRITICAL":
            return "1", "1"
        if sev == "HIGH":
            return "1", "2"
        if sev == "MEDIUM":
            return "2", "2"
        return "3", "3"

    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        table_name = kwargs.get("table") or self.table
        now_iso = datetime.now(timezone.utc).isoformat()
        urgency, impact = self._map_urgency_impact(record.severity)

        short_desc = f"[{record.severity}] Security Advisory: {record.title} ({record.item_id})"
        if len(short_desc) > 160:
            short_desc = short_desc[:157] + "..."

        desc_body = (
            f"Item ID: {record.item_id}\n"
            f"Type: {record.item_type.value}\n"
            f"Severity: {record.severity}\n"
            f"Analyst Sign-off: {record.analyst_id or 'Security Analyst'} ({record.updated_at})\n"
            f"Analyst Notes: {record.analyst_notes or 'None'}\n\n"
            f"APPROVED REMEDIATION:\n{record.effective_remediation}"
        )

        payload = {
            "short_description": short_desc,
            "description": desc_body,
            "urgency": urgency,
            "impact": impact,
            "category": "Security",
            "contact_type": "Automated AI Advisory",
            "work_notes": f"[AI Advisory Dispatch] Approved by {record.analyst_id or 'analyst'}. Edit distance ratio: {record.edit_distance_ratio}."
        }

        # Handle Dry-Run or Missing Credentials
        if dry_run or not (self.base_url and self.username and self.password):
            mock_connector = MockDispatchConnector()
            mock_receipt = mock_connector.dispatch(record, dry_run=True, simulated_target="SERVICENOW")
            external_id = f"DRYRUN-SNOW-{record.item_id}"
            return DispatchReceipt(
                target=self.target,
                external_id=external_id,
                url=f"{self.base_url or 'https://instance.service-now.com'}/nav_to.do?uri={table_name}.do?sys_id={external_id}",
                dispatched_at=now_iso,
                dispatched_by=record.analyst_id or "system",
                status="DRY_RUN",
                response_metadata={
                    "simulated_payload": payload,
                    "table": table_name,
                    "mock_file": mock_receipt.response_metadata.get("export_path")
                }
            )

        endpoint = f"{self.base_url}/api/now/table/{table_name}"
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        auth = (self.username, self.password)

        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(endpoint, json=payload, headers=headers, auth=auth)
                resp.raise_for_status()
                data = resp.json().get("result", {})
                incident_number = data.get("number", f"INC-{record.item_id}")
                sys_id = data.get("sys_id", "")
                inc_url = f"{self.base_url}/nav_to.do?uri={table_name}.do?sys_id={sys_id}"

                return DispatchReceipt(
                    target=self.target,
                    external_id=incident_number,
                    url=inc_url,
                    dispatched_at=now_iso,
                    dispatched_by=record.analyst_id or "system",
                    status="SUCCESS",
                    response_metadata=data
                )
        except Exception as e:
            logger.error(f"Failed to dispatch incident to ServiceNow: {e}")
            raise RuntimeError(f"ServiceNow dispatch failed: {e}") from e
