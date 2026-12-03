"""
Atlassian Jira Software REST API v3 Dispatch Connector.
Formats and dispatches approved security advisory proposals into Jira issues.
"""

from __future__ import annotations
import os
import json
import logging
from typing import Any, Dict, Optional
from datetime import datetime, timezone
import httpx

from .base import BaseDispatchConnector
from .mock_connector import MockDispatchConnector
from ..models import SignoffRecord, DispatchReceipt, DispatchTarget

logger = logging.getLogger("ai_advisory.dispatch.jira")


class JiraDispatchConnector(BaseDispatchConnector):
    """Connector for Atlassian Jira Cloud & Data Center v3 API."""

    target = DispatchTarget.JIRA

    def __init__(
        self,
        jira_url: Optional[str] = None,
        user_email: Optional[str] = None,
        api_token: Optional[str] = None,
        project_key: Optional[str] = None
    ):
        self.jira_url = (jira_url or os.getenv("JIRA_URL", "")).rstrip("/")
        self.user_email = user_email or os.getenv("JIRA_USER_EMAIL", "")
        self.api_token = api_token or os.getenv("JIRA_API_TOKEN", "")
        self.default_project_key = project_key or os.getenv("JIRA_PROJECT_KEY", "SEC")

    def _map_priority(self, severity: str, ssvc: Optional[str]) -> str:
        """Map security severity and SSVC decision to standard Jira priority."""
        if ssvc == "ACT" or severity.upper() == "CRITICAL":
            return "Highest"
        if ssvc == "ATTEND" or severity.upper() == "HIGH":
            return "High"
        if ssvc == "TRACK_STAR" or severity.upper() == "MEDIUM":
            return "Medium"
        return "Low"

    def _build_description_markdown(self, record: SignoffRecord) -> str:
        """Construct a structured Markdown ticket description for engineering triage."""
        meta = record.context_metadata or {}
        assets = meta.get("affected_assets") or [meta.get("asset")] if meta.get("asset") else []
        cve = meta.get("cve_id", "N/A")
        ssvc = meta.get("highest_ssvc_decision") or meta.get("ssvc_decision", "N/A")
        composite_risk = meta.get("max_composite_risk") or meta.get("composite_risk_score", "N/A")

        desc_lines = [
            f"## 🛡️ AI Security Advisory — Approved Remediation Ticket",
            f"**Item ID:** `{record.item_id}` | **Type:** `{record.item_type.value}` | **Severity:** `{record.severity}`",
            f"**Priority / SSVC:** `{ssvc}` | **Risk Score:** `{composite_risk}` | **CVE:** `{cve}`",
            f"",
            f"### 📍 Affected Assets & Scope",
            f"- **Target Assets:** {', '.join(f'`{a}`' for a in assets) if assets else 'N/A'}",
        ]

        if "choke_point_finding_id" in meta:
            desc_lines.extend([
                f"",
                f"### 🎯 Attack Path Choke Point",
                f"- **Choke Point Finding:** `{meta.get('choke_point_finding_id')}` on `{meta.get('choke_point_asset', 'N/A')}`",
                f"- **Rationale:** {meta.get('choke_point_rationale', 'N/A')}"
            ])

        if "mitre_technique_id" in meta or "mitre_tactics" in meta:
            desc_lines.extend([
                f"",
                f"### ⚔️ MITRE ATT&CK Mapping",
                f"- **Techniques:** `{meta.get('mitre_technique_id', 'N/A')}`"
            ])

        desc_lines.extend([
            f"",
            f"### 🛠️ Approved Remediation Playbook",
            f"```text",
            f"{record.effective_remediation}",
            f"```",
            f"",
            f"---",
            f"### ✍️ Human Sign-Off Provenance",
            f"- **Approved By:** `{record.analyst_id or 'Security Analyst'}`",
            f"- **Sign-off Date:** `{record.updated_at}`",
            f"- **Analyst Triage Notes:** {record.analyst_notes or 'None'}",
            f"- **AI Draft Edit Ratio:** `{record.edit_distance_ratio if record.edit_distance_ratio is not None else 1.0}` "
            f"*(1.0 = AI draft accepted verbatim; < 0.6 = substantial human modification)*"
        ])

        return "\n".join(desc_lines)

    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        project_key = kwargs.get("project_key") or self.default_project_key
        issue_type = kwargs.get("issue_type", "Bug")
        now_iso = datetime.now(timezone.utc).isoformat()
        priority_name = self._map_priority(
            record.severity,
            record.context_metadata.get("highest_ssvc_decision") or record.context_metadata.get("ssvc_decision")
        )
        desc_md = self._build_description_markdown(record)

        summary_title = f"[{record.severity}] {record.title} ({record.item_id})"
        # Jira summaries max 255 chars
        if len(summary_title) > 250:
            summary_title = summary_title[:247] + "..."

        issue_payload = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary_title,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": desc_md}]
                        }
                    ]
                },
                "issuetype": {"name": issue_type},
                "priority": {"name": priority_name},
                "labels": ["ai-security-advisory", f"severity-{record.severity.lower()}", f"type-{record.item_type.value.lower()}"]
            }
        }

        # Handle Dry-Run or Unconfigured Credentials
        if dry_run or not (self.jira_url and self.user_email and self.api_token):
            mock_connector = MockDispatchConnector()
            mock_receipt = mock_connector.dispatch(record, dry_run=True, simulated_target="JIRA")
            external_id = f"DRYRUN-{project_key}-{record.item_id}"
            return DispatchReceipt(
                target=self.target,
                external_id=external_id,
                url=f"{self.jira_url or 'https://jira.internal'}/browse/{external_id}",
                dispatched_at=now_iso,
                dispatched_by=record.analyst_id or "system",
                status="DRY_RUN",
                response_metadata={
                    "simulated_payload": issue_payload,
                    "mock_file": mock_receipt.response_metadata.get("export_path")
                }
            )

        # Live Jira Cloud API call
        endpoint = f"{self.jira_url}/rest/api/3/issue"
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        auth = (self.user_email, self.api_token)

        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(endpoint, json=issue_payload, headers=headers, auth=auth)
                resp.raise_for_status()
                data = resp.json()
                issue_key = data.get("key", f"{project_key}-UNKNOWN")
                issue_url = f"{self.jira_url}/browse/{issue_key}"

                return DispatchReceipt(
                    target=self.target,
                    external_id=issue_key,
                    url=issue_url,
                    dispatched_at=now_iso,
                    dispatched_by=record.analyst_id or "system",
                    status="SUCCESS",
                    response_metadata=data
                )
        except Exception as e:
            logger.error(f"Failed to dispatch issue to Jira: {e}")
            raise RuntimeError(f"Jira dispatch failed: {e}") from e
