"""
GitHub Issues and Pull Request Dispatch Connector.
Publishes approved security advisory proposals to GitHub repositories as issues or patch PRs.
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

logger = logging.getLogger("ai_advisory.dispatch.github")


class GitHubDispatchConnector(BaseDispatchConnector):
    """Connector for GitHub REST API (Issues & PRs)."""

    def __init__(
        self,
        target: DispatchTarget = DispatchTarget.GITHUB_ISSUE,
        github_token: Optional[str] = None,
        repository: Optional[str] = None,
        api_base_url: Optional[str] = None
    ):
        self.target = target
        self.token = github_token or os.getenv("GITHUB_TOKEN", "")
        self.repository = repository or os.getenv("GITHUB_REPOSITORY", "organization/target-repo")
        self.api_base_url = (api_base_url or os.getenv("GITHUB_API_URL", "https://api.github.com")).rstrip("/")

    def _build_issue_body(self, record: SignoffRecord) -> str:
        """Construct GitHub markdown issue body."""
        meta = record.context_metadata or {}
        assets = meta.get("affected_assets") or [meta.get("asset")] if meta.get("asset") else []
        cve = meta.get("cve_id", "N/A")
        ssvc = meta.get("highest_ssvc_decision") or meta.get("ssvc_decision", "N/A")

        body_lines = [
            f"# 🛡️ Security Advisory Notice — {record.title}",
            f"",
            f"| Attribute | Value |",
            f"| :--- | :--- |",
            f"| **Item ID** | `{record.item_id}` |",
            f"| **Severity** | **`{record.severity}`** |",
            f"| **Type** | `{record.item_type.value}` |",
            f"| **SSVC Decision** | `{ssvc}` |",
            f"| **CVE Identifier** | `{cve}` |",
            f"| **Target Scope** | {', '.join(f'`{a}`' for a in assets) if assets else 'N/A'} |",
            f"",
            f"### 📋 Approved Remediation Playbook",
            f"```text",
            f"{record.effective_remediation}",
            f"```",
            f"",
            f"---",
            f"### ✍️ Human-in-the-Loop Sign-Off Audit",
            f"- **Authorizing Analyst:** `{record.analyst_id or 'Security Lead'}`",
            f"- **Approval Timestamp:** `{record.updated_at}`",
            f"- **Analyst Triage Notes:** {record.analyst_notes or 'None'}",
            f"- **AI Remediation Edit Distance:** `{record.edit_distance_ratio if record.edit_distance_ratio is not None else 1.0}`"
        ]
        return "\n".join(body_lines)

    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        repo = kwargs.get("repo") or self.repository
        now_iso = datetime.now(timezone.utc).isoformat()
        body_md = self._build_issue_body(record)
        title = f"[{record.severity}] {record.title} ({record.item_id})"

        payload = {
            "title": title,
            "body": body_md,
            "labels": [
                "security",
                "ai-advisory",
                f"severity:{record.severity.lower()}",
                f"type:{record.item_type.value.lower()}"
            ]
        }

        # Handle Dry-Run or Missing Credentials
        if dry_run or not self.token or "/" not in repo:
            mock_connector = MockDispatchConnector()
            mock_receipt = mock_connector.dispatch(record, dry_run=True, simulated_target=self.target.value)
            external_id = f"DRYRUN-GH-{record.item_id}"
            return DispatchReceipt(
                target=self.target,
                external_id=external_id,
                url=f"https://github.com/{repo}/issues/{record.item_id}",
                dispatched_at=now_iso,
                dispatched_by=record.analyst_id or "system",
                status="DRY_RUN",
                response_metadata={
                    "simulated_payload": payload,
                    "target_repo": repo,
                    "mock_file": mock_receipt.response_metadata.get("export_path")
                }
            )

        # Live GitHub API call
        endpoint = f"{self.api_base_url}/repos/{repo}/issues"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }

        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(endpoint, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                issue_number = data.get("number", "1")
                issue_url = data.get("html_url", f"https://github.com/{repo}/issues/{issue_number}")

                return DispatchReceipt(
                    target=self.target,
                    external_id=f"#{issue_number}",
                    url=issue_url,
                    dispatched_at=now_iso,
                    dispatched_by=record.analyst_id or "system",
                    status="SUCCESS",
                    response_metadata=data
                )
        except Exception as e:
            logger.error(f"Failed to dispatch to GitHub: {e}")
            raise RuntimeError(f"GitHub dispatch failed: {e}") from e
