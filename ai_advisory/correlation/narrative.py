from __future__ import annotations
import os
import re
import json
import asyncio
import logging
from typing import Dict, Any, List, Optional
import httpx

from ..models import CorrelationCluster, CorrelationNarrative, RootCauseType
from .prompts import build_correlation_prompt_payload

logger = logging.getLogger("ai_advisory.correlation.narrative")


class CorrelationNarrator:
    """
    AI Advisory Narrator for Finding Clusters.
    Generates plain-language root-cause narratives, deduplicated blast-radius estimates,
    and single-point remediation strategies using live LLMs or deterministic expert heuristics.
    """

    def __init__(self, provider: Optional[str] = None):
        self.gemini_key = os.getenv("GEMINI_API_KEY")
        self.openai_key = os.getenv("OPENAI_API_KEY")
        self.anthropic_key = os.getenv("ANTHROPIC_API_KEY")

        raw_host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
        if "localhost" in raw_host:
            raw_host = raw_host.replace("localhost", "127.0.0.1")
        self.ollama_host = raw_host

        self.provider = provider or self._detect_provider()
        self._ollama_lock_instance: Optional[asyncio.Lock] = None

    @property
    def ollama_lock(self) -> asyncio.Lock:
        if self._ollama_lock_instance is None:
            self._ollama_lock_instance = asyncio.Lock()
        return self._ollama_lock_instance

    def _detect_provider(self) -> str:
        provider_env = os.getenv("LLM_PROVIDER", "").lower().strip()
        if provider_env in ["ollama", "gemini", "openai", "anthropic", "offline"]:
            return provider_env
        if self.gemini_key:
            return "gemini"
        if self.openai_key:
            return "openai"
        if self.anthropic_key:
            return "anthropic"
        return "offline"

    async def generate_narrative(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        """Generate schema-validated narrative for a correlated finding cluster."""
        # 1. Attempt Live LLM Generation if configured
        if self.provider == "gemini" and self.gemini_key:
            try:
                return await self._generate_with_gemini(cluster, member_findings)
            except Exception as e:
                logger.warning(f"Gemini cluster narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "openai" and self.openai_key:
            try:
                return await self._generate_with_openai(cluster, member_findings)
            except Exception as e:
                logger.warning(f"OpenAI cluster narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "anthropic" and self.anthropic_key:
            try:
                return await self._generate_with_anthropic(cluster, member_findings)
            except Exception as e:
                logger.warning(f"Anthropic cluster narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "ollama":
            try:
                return await self._generate_with_ollama(cluster, member_findings)
            except Exception as e:
                err_detail = str(e) or type(e).__name__
                logger.warning(f"Ollama cluster narrative generation failed ({err_detail}). Falling back to heuristic.")

        # 2. High-Fidelity Deterministic Fallback Heuristic
        return self._generate_offline_heuristic(cluster, member_findings)

    def generate_narrative_sync(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        """Synchronous version for offline/CLI workflows."""
        return self._generate_offline_heuristic(cluster, member_findings)

    async def _generate_with_gemini(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        payload = build_correlation_prompt_payload(cluster.model_dump(), member_findings)
        model = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.gemini_key}"

        body = {
            "system_instruction": {"parts": [{"text": payload["system"]}]},
            "contents": [{"parts": [{"text": payload["user"]}]}],
            "generationConfig": {"response_mime_type": "application/json", "temperature": 0.2}
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(text)
            return CorrelationNarrative.model_validate(parsed)

    async def _generate_with_openai(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        payload = build_correlation_prompt_payload(cluster.model_dump(), member_findings)
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {self.openai_key}"},
                json={
                    "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                    "messages": [
                        {"role": "system", "content": payload["system"]},
                        {"role": "user", "content": payload["user"]}
                    ],
                    "response_format": {"type": "json_object"},
                    "temperature": 0.2
                }
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return CorrelationNarrative.model_validate(parsed)

    async def _generate_with_anthropic(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        payload = build_correlation_prompt_payload(cluster.model_dump(), member_findings)
        model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self.anthropic_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json"
                },
                json={
                    "model": model,
                    "max_tokens": 2048,
                    "system": payload["system"],
                    "messages": [{"role": "user", "content": payload["user"]}]
                }
            )
            resp.raise_for_status()
            content = resp.json()["content"][0]["text"]
            parsed = json.loads(content)
            return CorrelationNarrative.model_validate(parsed)

    async def _generate_with_ollama(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        payload = build_correlation_prompt_payload(cluster.model_dump(), member_findings)
        model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
        timeout_cfg = httpx.Timeout(60.0, connect=5.0)
        async with self.ollama_lock:
            async with httpx.AsyncClient(timeout=timeout_cfg) as client:
                resp = await client.post(
                    f"{self.ollama_host}/api/chat",
                    json={
                        "model": model,
                        "messages": [
                            {"role": "system", "content": payload["system"]},
                            {"role": "user", "content": payload["user"]}
                        ],
                        "format": "json",
                        "stream": False,
                        "options": {"temperature": 0.2}
                    }
                )
                resp.raise_for_status()
                data = resp.json()
                content = data.get("message", {}).get("content", "{}")
                cleaned = re.sub(r"^```json\s*", "", content.strip())
                cleaned = re.sub(r"```$", "", cleaned.strip())
                parsed = json.loads(cleaned)
                return CorrelationNarrative.model_validate(parsed)

    def _generate_offline_heuristic(
        self,
        cluster: CorrelationCluster,
        member_findings: List[Dict[str, Any]]
    ) -> CorrelationNarrative:
        """High-fidelity deterministic root-cause narrative heuristic."""
        cve = cluster.cve_id or "untracked flaw"
        comp = cluster.affected_component or "shared infrastructure component"
        assets_count = len(cluster.affected_assets)
        assets_preview = ", ".join(cluster.affected_assets[:3])
        if assets_count > 3:
            assets_preview += f" and {assets_count - 3} other hosts"

        rc_type = cluster.root_cause_type

        if rc_type == RootCauseType.SHARED_VULNERABLE_PACKAGE:
            root_cause = (
                f"Fleet-wide dependency propagation: Multiple independent workloads ingest the vulnerable package "
                f"'{comp}' ({cve}), propagating the identical exploit primitive across {assets_count} targets."
            )
            shared_mech = (
                f"Potential shared deployment artifact, parent dependency manifest, or build pipeline may distribute "
                f"the vulnerable {comp} dependency across {assets_preview} (unverified hypothesis pending pipeline audit)."
            )
            blast_radius = (
                f"{assets_count} service instances exposed. If an attacker leverages this flaw on any single instance, "
                f"identical privilege levels and trust boundaries across the fleet are vulnerable to lateral pivot."
            )
            unified_fix = (
                f"Upgrade '{comp}' across affected configurations in {assets_preview} to address the "
                f"{cluster.total_findings} identified finding(s), and verify builds across the affected components."
            )
            priority = (
                "P0 Emergency Base Image Hotfix" if cluster.max_severity == "CRITICAL"
                else "P1 Scheduled Centralized Dependency Upgrade"
            )

        elif rc_type == RootCauseType.SHARED_INFRASTRUCTURE_MISCONFIG:
            root_cause = (
                f"Systemic infrastructure policy drift: {cluster.title} observed consistently across {assets_count} endpoints."
            )
            shared_mech = (
                f"Shared reverse proxy, ingress controller, or Terraform/IaC template deployed without baseline "
                f"security hardening across {assets_preview}."
            )
            blast_radius = (
                f"Pervasive exposure across {assets_count} hosts, undermining transit confidentiality and compliance audits."
            )
            unified_fix = (
                "Update central ingress gateway or global CDN/WAF security policy to enforce modern hardening standards "
                "fleet-wide with a single deployment."
            )
            priority = "P1 Infrastructure Hardening Sprint"

        elif rc_type == RootCauseType.COMMON_EXPOSED_SERVICE:
            root_cause = (
                f"Unrestricted daemon network exposure: Unauthenticated or exposed service instances discovered across {assets_count} nodes."
            )
            shared_mech = (
                "Default daemon binding to 0.0.0.0 combined with permissive security group or subnet routing rules."
            )
            blast_radius = (
                f"Direct unauthenticated access to internal services on {assets_preview}, enabling unauthorized data access or persistence."
            )
            unified_fix = (
                "Apply global VPC security group rules restricting ingress to authorized internal bastion CIDRs and mandate authentication."
            )
            priority = "P0 Critical Network Containment"

        elif rc_type == RootCauseType.SHARED_CODEBASE_FLAW:
            root_cause = (
                f"Shared application vulnerability pattern: {cluster.title} identified across {assets_count} endpoints."
            )
            shared_mech = (
                "Shared middleware, authentication handler, or utility code lacking centralized input validation or access control."
            )
            blast_radius = (
                f"{assets_count} endpoints affected across {assets_preview}, exposing sensitive application data or logic."
            )
            unified_fix = (
                "Implement centralized validation and authorization middleware at the framework router level to secure all endpoints."
            )
            priority = "P1 Application Security Patch"

        else:
            root_cause = (
                f"Correlated security group: {cluster.total_findings} findings linked by common severity and architectural domain."
            )
            shared_mech = f"Common operational environment across {assets_preview}."
            blast_radius = f"Impact localized to {assets_count} related assets."
            unified_fix = "Coordinate cross-team remediation sprint targeting the shared asset cluster."
            priority = "P2 Standard Maintenance Sprint"

        return CorrelationNarrative(
            root_cause_summary=root_cause,
            shared_mechanism=shared_mech,
            blast_radius_summary=blast_radius,
            unified_remediation_strategy=unified_fix,
            priority_guidance=priority
        )
