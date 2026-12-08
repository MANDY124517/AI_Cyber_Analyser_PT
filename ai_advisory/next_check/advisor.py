"""
Schema-Constrained AI Next-Check Advisory Suggester.

Produces evidence-tailored verification playbooks with strict safety ratings.
Supports multi-backend live LLMs (Gemini, OpenAI, Ollama) with 100% deterministic offline fallback.
"""

from __future__ import annotations
import os
import re
import json
import asyncio
import logging
from typing import Dict, Any, List, Optional
import httpx

from ai_advisory.next_check.models import (
    NextCheckSuggestion,
    FindingNextCheckPlan,
    SafetyRating,
    NextCheckType
)
from ai_advisory.next_check.rule_engine import NextCheckRule, extract_port_from_endpoint
from ai_advisory.next_check.prompts import (
    SYSTEM_NEXT_CHECK_PROMPT,
    build_next_check_user_prompt
)

logger = logging.getLogger(__name__)


def _sanitize_for_command(val: Any) -> str:
    """Sanitize inputs inserted into command templates to prevent shell/template injection."""
    if val is None:
        return ""
    s = str(val).strip()
    return re.sub(r"[\x00-\x1f\x7f'\"`()\\;$|&><!{}]", "", s)


def _derive_id_minus_1(endpoint: str) -> str:
    """Derive preceding ID by decrementing terminal numeric path segment in endpoint, or return explicit placeholder."""
    if not endpoint:
        return "{id_minus_1}"
    clean_ep = endpoint.strip().split("?")[0].rstrip("/")
    segments = clean_ep.split("/")
    if segments and segments[-1].isdigit():
        val = int(segments[-1])
        return str(max(0, val - 1))
    return "{id_minus_1}"


class NextCheckAdvisor:
    """AI advisor that tailors baseline security verification rules to specific finding telemetry."""

    def __init__(
        self,
        provider: Optional[str] = None,
        ollama_host: Optional[str] = None,
        gemini_key: Optional[str] = None,
        openai_key: Optional[str] = None,
        anthropic_key: Optional[str] = None
    ):
        self.gemini_key = gemini_key or os.getenv("GEMINI_API_KEY")
        self.openai_key = openai_key or os.getenv("OPENAI_API_KEY")
        self.anthropic_key = anthropic_key or os.getenv("ANTHROPIC_API_KEY")

        raw_host = ollama_host or os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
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

    async def generate_plan(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        """Generate schema-validated next-check plan using live LLM or offline deterministic fallback."""
        if self.provider == "gemini" and self.gemini_key:
            try:
                return await self._generate_with_gemini(finding, matched_rules)
            except Exception as e:
                logger.warning(f"Gemini next-check generation failed: {e}. Falling back to deterministic plan.")

        elif self.provider == "openai" and self.openai_key:
            try:
                return await self._generate_with_openai(finding, matched_rules)
            except Exception as e:
                logger.warning(f"OpenAI next-check generation failed: {e}. Falling back to deterministic plan.")

        elif self.provider == "anthropic":
            if not self.anthropic_key:
                raise ValueError("Anthropic provider configured but ANTHROPIC_API_KEY is not set.")
            try:
                return await self._generate_with_anthropic(finding, matched_rules)
            except Exception as e:
                logger.warning(f"Anthropic next-check generation failed: {e}. Falling back to deterministic plan.")

        elif self.provider == "ollama":
            try:
                return await self._generate_with_ollama(finding, matched_rules)
            except Exception as e:
                err_detail = str(e) or type(e).__name__
                logger.warning(f"Ollama next-check generation failed ({err_detail}). Falling back to deterministic plan.")

        return self.generate_plan_sync(finding, matched_rules)

    def generate_plan_sync(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        """Deterministic offline plan generator (0ms, 100% reproducible)."""
        return self._generate_offline_plan(finding, matched_rules)

    def _generate_offline_plan(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        """Tailors baseline rule templates to the target finding telemetry without an LLM."""
        def _get(f: str, d: Any = "") -> Any:
            if isinstance(finding, dict):
                return finding.get(f, d)
            return getattr(finding, f, d)

        fid = _get("id", "SEC-UNKNOWN")
        title = _get("title", "Security Finding")
        sev = _get("severity", "MEDIUM")
        asset = _get("asset", "target.internal")
        endpoint = _get("endpoint", "") or ""
        evidence = _get("evidence", {}) or {}

        # 1. Parameter extraction
        param = "id"
        if isinstance(evidence, dict):
            if "parameter" in evidence:
                param = str(evidence["parameter"])
            elif "param" in evidence:
                param = str(evidence["param"])
            elif "header" in evidence:
                param = str(evidence["header"])

        # 2. Port and open ports extraction
        open_ports: List[int] = []
        if isinstance(evidence, dict):
            if "open_ports" in evidence and isinstance(evidence["open_ports"], list):
                open_ports.extend([int(p) for p in evidence["open_ports"] if str(p).isdigit()])
            if "port" in evidence and str(evidence["port"]).isdigit():
                open_ports.append(int(evidence["port"]))
        ep_port = extract_port_from_endpoint(endpoint)
        if ep_port is not None and ep_port not in open_ports:
            open_ports.append(ep_port)

        # 3. URL target formation
        clean_endpoint = endpoint.strip()
        if clean_endpoint.startswith("GET ") or clean_endpoint.startswith("POST ") or clean_endpoint.startswith("PUT "):
            clean_endpoint = clean_endpoint.split(" ", 1)[1]
        if clean_endpoint.startswith("http"):
            target_url = clean_endpoint
        elif clean_endpoint.startswith("/"):
            target_url = f"https://{asset}{clean_endpoint}"
        else:
            target_url = f"https://{asset}"

        target_base_url = target_url.split("?")[0].rstrip("/")

        access_key = "AKIAIOSFODNN7EXAMPLE"
        if isinstance(evidence, dict) and "access_key_preview" in evidence:
            access_key = str(evidence["access_key_preview"])

        suggestions: List[NextCheckSuggestion] = []
        for idx, rule in enumerate(matched_rules, 1):
            # Resolve port specifically for this rule
            port = "443"
            if ep_port is not None and (not rule.ports or ep_port in rule.ports):
                port = str(ep_port)
            elif rule.ports:
                matching_port = next((p for p in open_ports if p in rule.ports), None)
                if matching_port is not None:
                    port = str(matching_port)
                else:
                    port = str(rule.ports[0])
            elif open_ports:
                port = str(open_ports[0])

            safe_asset = _sanitize_for_command(asset)
            safe_port = _sanitize_for_command(port)
            safe_target_url = _sanitize_for_command(target_url)
            safe_target_base_url = _sanitize_for_command(target_base_url)
            safe_param = _sanitize_for_command(param)
            safe_access_key = _sanitize_for_command(access_key)
            id_minus_1 = _derive_id_minus_1(endpoint)

            cmd = rule.command_template
            cmd = cmd.replace("{target_asset}", safe_asset)
            cmd = cmd.replace("{port}", safe_port)
            cmd = cmd.replace("{target_url}", safe_target_url)
            cmd = cmd.replace("{target_base_url}", safe_target_base_url)
            cmd = cmd.replace("{param}", safe_param)
            cmd = cmd.replace("{access_key}", safe_access_key)
            cmd = cmd.replace("{id_minus_1}", id_minus_1)

            suggestions.append(
                NextCheckSuggestion(
                    check_id=f"NC-{fid}-{idx:02d}",
                    title=rule.title,
                    test_type=rule.test_type,
                    safety_rating=rule.safety_rating,
                    authorization_required=rule.authorization_required,
                    prerequisite_finding_id=fid,
                    target_asset=asset,
                    target_endpoint=endpoint or f"{port}/tcp",
                    mitre_technique_id=rule.mitre_technique_id,
                    rationale=rule.rationale,
                    recommended_tool=rule.recommended_tool,
                    command_template=cmd,
                    expected_positive_indicator=rule.expected_positive_indicator,
                    expected_negative_indicator=rule.expected_negative_indicator
                )
            )

        safe_cnt = sum(1 for s in suggestions if s.safety_rating == "SAFE_READ_ONLY")
        low_cnt = sum(1 for s in suggestions if s.safety_rating == "LOW_IMPACT_PROBE")
        intrusive_cnt = sum(1 for s in suggestions if s.safety_rating == "POTENTIALLY_INTRUSIVE")

        exec_rationale = (
            f"Following detection of {sev} vulnerability '{title}' on {asset}, "
            f"security operations recommends {len(suggestions)} verification tests "
            f"({safe_cnt} passive read-only, {low_cnt} benign probes, {intrusive_cnt} requiring authorization) "
            f"to establish blast radius and validate defensive controls."
        )

        return FindingNextCheckPlan(
            finding_id=fid,
            finding_title=title,
            finding_severity=sev,
            asset=asset,
            total_checks=len(suggestions),
            safe_checks_count=safe_cnt,
            low_impact_count=low_cnt,
            intrusive_checks_count=intrusive_cnt,
            executive_rationale=exec_rationale,
            suggestions=suggestions
        )

    async def _generate_with_gemini(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        f_dict = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
        rules_data = [r.model_dump() for r in matched_rules]
        user_prompt = build_next_check_user_prompt(f_dict, rules_data)
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.gemini_key}"

        body = {
            "system_instruction": {"parts": [{"text": SYSTEM_NEXT_CHECK_PROMPT}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {"response_mime_type": "application/json", "temperature": 0.2}
        }
        timeout_cfg = httpx.Timeout(20.0, connect=3.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(text)
            return self._parse_and_validate(parsed, finding, matched_rules)

    async def _generate_with_openai(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        f_dict = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
        rules_data = [r.model_dump() for r in matched_rules]
        user_prompt = build_next_check_user_prompt(f_dict, rules_data)
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        url = "https://api.openai.com/v1/chat/completions"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_NEXT_CHECK_PROMPT},
                {"role": "user", "content": user_prompt}
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.2
        }
        headers = {"Authorization": f"Bearer {self.openai_key}"}
        timeout_cfg = httpx.Timeout(20.0, connect=3.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return self._parse_and_validate(parsed, finding, matched_rules)

    async def _generate_with_anthropic(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        f_dict = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
        rules_data = [r.model_dump() for r in matched_rules]
        user_prompt = build_next_check_user_prompt(f_dict, rules_data)
        model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")
        headers = {
            "x-api-key": self.anthropic_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        body = {
            "model": model,
            "max_tokens": 4096,
            "system": SYSTEM_NEXT_CHECK_PROMPT,
            "messages": [{"role": "user", "content": user_prompt}]
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post("https://api.anthropic.com/v1/messages", json=body, headers=headers)
            resp.raise_for_status()
            content = resp.json()["content"][0]["text"]
            cleaned = re.sub(r"^```json\s*", "", content.strip())
            cleaned = re.sub(r"```$", "", cleaned.strip())
            parsed = json.loads(cleaned)
            return self._parse_and_validate(parsed, finding, matched_rules)

    async def _generate_with_ollama(
        self,
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        f_dict = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
        rules_data = [r.model_dump() for r in matched_rules]
        user_prompt = build_next_check_user_prompt(f_dict, rules_data)
        model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
        url = f"{self.ollama_host}/api/chat"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_NEXT_CHECK_PROMPT},
                {"role": "user", "content": user_prompt}
            ],
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.2}
        }
        timeout_cfg = httpx.Timeout(60.0, connect=5.0)
        async with self.ollama_lock:
            async with httpx.AsyncClient(timeout=timeout_cfg) as client:
                resp = await client.post(url, json=body)
                resp.raise_for_status()
                data = resp.json()
                content = data.get("message", {}).get("content", "{}")
                cleaned = re.sub(r"^```json\s*", "", content.strip())
                cleaned = re.sub(r"```$", "", cleaned.strip())
                parsed = json.loads(cleaned)
                return self._parse_and_validate(parsed, finding, matched_rules)

    def _parse_and_validate(
        self,
        parsed: Dict[str, Any],
        finding: Any,
        matched_rules: List[NextCheckRule]
    ) -> FindingNextCheckPlan:
        """Validate LLM output and populate counts accurately, enforcing authoritative baseline rules."""
        def _get(f: str, d: Any = "") -> Any:
            if isinstance(finding, dict):
                return finding.get(f, d)
            return getattr(finding, f, d)

        fid = _get("id", "SEC-UNKNOWN")
        parsed["finding_id"] = fid
        parsed["finding_title"] = _get("title", "Security Finding")
        parsed["finding_severity"] = _get("severity", "MEDIUM")
        parsed["asset"] = _get("asset", "target.internal")

        suggs = parsed.get("suggestions", [])
        if not suggs:
            # Fallback to offline plan if LLM produced empty suggestions
            return self._generate_offline_plan(finding, matched_rules)

        rule_map_by_id = {r.rule_id: r for r in matched_rules}
        rule_map_by_title = {r.title.strip().lower(): r for r in matched_rules}

        valid_suggs: List[NextCheckSuggestion] = []
        for s in suggs:
            if not isinstance(s, dict):
                continue

            matching_rule = None
            raw_rule_id = s.get("rule_id") or s.get("check_id") or ""
            if raw_rule_id in rule_map_by_id:
                matching_rule = rule_map_by_id[raw_rule_id]
            elif s.get("title", "").strip().lower() in rule_map_by_title:
                matching_rule = rule_map_by_title[s.get("title", "").strip().lower()]

            if not matching_rule:
                continue

            # Enforce authoritative metadata from baseline rule catalog
            s["safety_rating"] = matching_rule.safety_rating
            s["authorization_required"] = matching_rule.authorization_required
            s["test_type"] = matching_rule.test_type
            s["recommended_tool"] = matching_rule.recommended_tool
            s["mitre_technique_id"] = matching_rule.mitre_technique_id
            s["prerequisite_finding_id"] = fid
            s["target_asset"] = parsed["asset"]
            try:
                valid_suggs.append(NextCheckSuggestion.model_validate(s))
            except Exception as e:
                logger.debug(f"Failed to validate single suggestion: {e}")

        if not valid_suggs:
            return self._generate_offline_plan(finding, matched_rules)

        safe_cnt = sum(1 for s in valid_suggs if s.safety_rating == "SAFE_READ_ONLY")
        low_cnt = sum(1 for s in valid_suggs if s.safety_rating == "LOW_IMPACT_PROBE")
        intrusive_cnt = sum(1 for s in valid_suggs if s.safety_rating == "POTENTIALLY_INTRUSIVE")

        parsed["suggestions"] = valid_suggs
        parsed["total_checks"] = len(valid_suggs)
        parsed["safe_checks_count"] = safe_cnt
        parsed["low_impact_count"] = low_cnt
        parsed["intrusive_checks_count"] = intrusive_cnt

        return FindingNextCheckPlan.model_validate(parsed)

