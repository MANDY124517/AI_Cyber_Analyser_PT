"""
GitHub Issues and Pull Request Dispatch Connector.
Publishes approved security advisory proposals to GitHub repositories as issues or patch PRs.
"""

from __future__ import annotations
import base64
import os
import re
import uuid
import logging
from typing import Any, Dict, Optional
from datetime import datetime, timezone
from types import ModuleType

httpx: Optional[ModuleType]
try:
    import httpx as _httpx
    httpx = _httpx
except ImportError:  # pragma: no cover - allow dry-run/offline use if httpx is missing
    httpx = None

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

    @staticmethod
    def _slugify(value: str, max_len: int = 36) -> str:
        """Convert arbitrary titles/IDs into safe Git ref slugs."""
        cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", (value or "").lower()).strip("-")
        return (cleaned[:max_len].strip("-") or "fix")

    def _build_branch_name(self, record: SignoffRecord, override: Optional[str] = None) -> str:
        """Build deterministic remediation branch name for PR dispatch."""
        if override and override.strip():
            return override.strip().lstrip("/")
        meta = record.context_metadata or {}
        anchor = meta.get("cve_id") or record.item_id
        slug = self._slugify(record.title)
        return f"remediation/{self._slugify(anchor, max_len=24)}-{slug}"

    @staticmethod
    def _sanitize_title(raw_title: str, max_len: int = 240) -> str:
        """Strip embedded newlines/control chars and enforce GitHub title length limits."""
        single_line = re.sub(r"[\r\n\t\x00-\x1f]+", " ", raw_title or "").strip()
        single_line = re.sub(r"\s{2,}", " ", single_line)
        if len(single_line) <= max_len:
            return single_line
        return single_line[: max_len - 3].rstrip() + "..."

    def _resolve_file_path(self, record: SignoffRecord, override: Optional[str] = None) -> str:
        """Determine safe target repository file path without overwriting arbitrary source files with Markdown."""
        candidate: Optional[str] = None
        if override and override.strip():
            candidate = override.strip().lstrip("/")
        else:
            meta = record.context_metadata or {}
            if isinstance(meta.get("file_path"), str) and meta["file_path"].strip():
                candidate = meta["file_path"].strip().lstrip("/")

        if candidate:
            lower = candidate.lower()
            if lower.endswith((".patch", ".diff", ".md", ".markdown", ".txt")):
                return candidate
            return f"{candidate}.remediation.md"

        return f"security-remediations/{self._slugify(record.item_id, max_len=32)}.md"

    def _build_patch_file_content(self, record: SignoffRecord, file_path: str) -> str:
        """Generate commit file content from approved remediation and patch snippet."""
        meta = record.context_metadata or {}
        code_patch = (meta.get("code_sample_patch") or "").strip()

        if file_path.endswith(".patch") or file_path.endswith(".diff"):
            if code_patch:
                return code_patch + "\n"
            return record.effective_remediation + "\n"

        lines = [
            f"# Security Remediation: {record.title} ({record.item_id})",
            "",
            f"- **Severity:** `{record.severity}`",
            f"- **Type:** `{record.item_type.value}`",
            f"- **CVE:** `{meta.get('cve_id', 'N/A')}`",
            f"- **Asset:** `{meta.get('asset', 'N/A')}`",
            f"- **Approved By:** `{record.analyst_id or 'Security Lead'}`",
            "",
            "## Approved Remediation",
            "",
            record.effective_remediation,
        ]
        if code_patch:
            lines.extend([
                "",
                "## Patch / Configuration Snippet",
                "",
                "```",
                code_patch,
                "```",
            ])
        lines.append("")
        return "\n".join(lines)

    def _build_pr_body(
        self,
        record: SignoffRecord,
        branch_name: str,
        base_branch: str,
        file_path: str,
    ) -> str:
        """Construct GitHub Pull Request markdown body with patch preview and audit trail."""
        meta = record.context_metadata or {}
        code_patch = (meta.get("code_sample_patch") or "").strip()
        sections = [
            self._build_issue_body(record),
            "",
            "---",
            "### Automated Remediation PR Metadata",
            f"- **Source Branch:** `{branch_name}`",
            f"- **Base Branch:** `{base_branch}`",
            f"- **Committed Artifact:** `{file_path}`",
        ]
        if code_patch:
            sections.extend([
                "",
                "### Patch Preview",
                "```diff",
                code_patch,
                "```",
            ])
        return "\n".join(sections)

    def _dispatch_issue(
        self,
        record: SignoffRecord,
        repo: str,
        now_iso: str,
        dry_run: bool,
    ) -> DispatchReceipt:
        """Dispatch as a GitHub Issue."""
        body_md = self._build_issue_body(record)
        title = self._sanitize_title(f"[{record.severity}] {record.title} ({record.item_id})")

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

        if httpx is None:
            raise RuntimeError(
                "httpx is required for live GitHub dispatch. Install dependencies with 'pip install -r requirements.txt'."
            )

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
            logger.error(f"Failed to dispatch GitHub issue: {e}")
            raise RuntimeError(f"GitHub dispatch failed: {e}") from e

    def _dispatch_pull_request(
        self,
        record: SignoffRecord,
        repo: str,
        now_iso: str,
        dry_run: bool,
        base_branch: Optional[str] = None,
        branch_name: Optional[str] = None,
        file_path: Optional[str] = None,
        draft_pr: bool = True,
    ) -> DispatchReceipt:
        """Create a remediation branch, commit patch/advisory content, and open a GitHub PR."""
        resolved_base = (base_branch or os.getenv("GITHUB_BASE_BRANCH", "main")).strip()
        resolved_branch = self._build_branch_name(record, override=branch_name)
        resolved_file = self._resolve_file_path(record, override=file_path)
        file_content = self._build_patch_file_content(record, resolved_file)
        pr_title = self._sanitize_title(
            f"[{record.severity}] Security Remediation: {record.title} ({record.item_id})"
        )
        commit_message = f"security({record.item_id}): apply approved remediation for {record.title}"
        pr_body = self._build_pr_body(record, resolved_branch, resolved_base, resolved_file)

        pr_payload = {
            "title": pr_title,
            "head": resolved_branch,
            "base": resolved_base,
            "body": pr_body,
            "draft": draft_pr,
        }

        if dry_run or not self.token or "/" not in repo:
            mock_connector = MockDispatchConnector()
            mock_receipt = mock_connector.dispatch(
                record,
                dry_run=True,
                simulated_target=DispatchTarget.GITHUB_PR.value,
            )
            external_id = f"DRYRUN-GH-PR-{record.item_id}"
            return DispatchReceipt(
                target=DispatchTarget.GITHUB_PR,
                external_id=external_id,
                url=f"https://github.com/{repo}/pull/DRYRUN-{record.item_id}",
                dispatched_at=now_iso,
                dispatched_by=record.analyst_id or "system",
                status="DRY_RUN",
                response_metadata={
                    "target_repo": repo,
                    "base_branch": resolved_base,
                    "branch_name": resolved_branch,
                    "file_path": resolved_file,
                    "commit_message": commit_message,
                    "patch_preview": file_content,
                    "simulated_payload": pr_payload,
                    "mock_file": mock_receipt.response_metadata.get("export_path"),
                }
            )

        if httpx is None:
            raise RuntimeError(
                "httpx is required for live GitHub PR dispatch. Install dependencies with 'pip install -r requirements.txt'."
            )

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        created_branch: Optional[str] = None
        try:
            with httpx.Client(timeout=20.0) as client:
                # 1. Resolve base branch if caller did not specify one explicitly
                if not base_branch:
                    repo_resp = client.get(f"{self.api_base_url}/repos/{repo}", headers=headers)
                    if repo_resp.is_success:
                        resolved_base = repo_resp.json().get("default_branch") or resolved_base
                        pr_payload["base"] = resolved_base

                # 2. Look up base branch commit SHA
                ref_resp = client.get(
                    f"{self.api_base_url}/repos/{repo}/git/ref/heads/{resolved_base}",
                    headers=headers,
                )
                ref_resp.raise_for_status()
                base_sha = ref_resp.json()["object"]["sha"]

                # 3. Create remediation branch (fallback to unique hex suffix if ref exists)
                create_ref_resp = client.post(
                    f"{self.api_base_url}/repos/{repo}/git/refs",
                    json={"ref": f"refs/heads/{resolved_branch}", "sha": base_sha},
                    headers=headers,
                )
                if create_ref_resp.status_code == 422:
                    resolved_branch = f"{resolved_branch}-{uuid.uuid4().hex[:6]}"
                    pr_payload["head"] = resolved_branch
                    create_ref_resp = client.post(
                        f"{self.api_base_url}/repos/{repo}/git/refs",
                        json={"ref": f"refs/heads/{resolved_branch}", "sha": base_sha},
                        headers=headers,
                    )
                create_ref_resp.raise_for_status()
                created_branch = resolved_branch

                # 4. Commit remediation/patch file onto the new branch
                contents_url = f"{self.api_base_url}/repos/{repo}/contents/{resolved_file}"
                existing_file_resp = client.get(
                    contents_url,
                    params={"ref": resolved_branch},
                    headers=headers,
                )
                put_payload: Dict[str, Any] = {
                    "message": commit_message,
                    "content": base64.b64encode(file_content.encode("utf-8")).decode("ascii"),
                    "branch": resolved_branch,
                }
                if existing_file_resp.is_success:
                    existing_sha = existing_file_resp.json().get("sha")
                    if existing_sha:
                        put_payload["sha"] = existing_sha

                commit_resp = client.put(contents_url, json=put_payload, headers=headers)
                commit_resp.raise_for_status()

                # 5. Open Pull Request
                pr_resp = client.post(
                    f"{self.api_base_url}/repos/{repo}/pulls",
                    json=pr_payload,
                    headers=headers,
                )
                pr_resp.raise_for_status()
                pr_data = pr_resp.json()
                pr_number = pr_data.get("number", "1")
                pr_url = pr_data.get("html_url", f"https://github.com/{repo}/pull/{pr_number}")

                return DispatchReceipt(
                    target=DispatchTarget.GITHUB_PR,
                    external_id=f"PR #{pr_number}",
                    url=pr_url,
                    dispatched_at=now_iso,
                    dispatched_by=record.analyst_id or "system",
                    status="SUCCESS",
                    response_metadata={
                        **pr_data,
                        "branch_name": resolved_branch,
                        "base_branch": resolved_base,
                        "file_path": resolved_file,
                    }
                )
        except Exception as e:
            if created_branch:
                try:
                    with httpx.Client(timeout=10.0) as cleanup_client:
                        cleanup_client.delete(
                            f"{self.api_base_url}/repos/{repo}/git/refs/heads/{created_branch}",
                            headers=headers,
                        )
                except Exception as cleanup_err:
                    logger.warning(f"Failed to clean up orphan branch '{created_branch}': {cleanup_err}")
            logger.error(f"Failed to dispatch GitHub PR: {e}")
            raise RuntimeError(f"GitHub PR dispatch failed: {e}") from e

    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        repo = kwargs.get("repo") or self.repository
        now_iso = datetime.now(timezone.utc).isoformat()

        if self.target == DispatchTarget.GITHUB_PR:
            return self._dispatch_pull_request(
                record=record,
                repo=repo,
                now_iso=now_iso,
                dry_run=dry_run,
                base_branch=kwargs.get("base_branch"),
                branch_name=kwargs.get("branch_name"),
                file_path=kwargs.get("file_path"),
                draft_pr=kwargs.get("draft_pr", True),
            )

        return self._dispatch_issue(
            record=record,
            repo=repo,
            now_iso=now_iso,
            dry_run=dry_run,
        )
