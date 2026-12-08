from __future__ import annotations
import os
import json
import asyncio
import logging
import re
from typing import Dict, Any, List, Optional
import httpx

from ..models import AttackPath, AttackPathNarrative
from .prompts import SYSTEM_ATTACK_PATH_PROMPT, build_attack_path_user_prompt

logger = logging.getLogger("ai_advisory.attack_path.narrative")


class AttackPathNarrator:
    """
    AI Advisory Narrator for Attack Paths.
    Generates plain-language breach scenarios, step-by-step kill chain walkthroughs,
    choke-point remediation justifications, and SIEM hunting rules.
    Operates via live LLMs or deterministic high-fidelity expert heuristics.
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
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        """Generate schema-validated narrative for an attack path."""
        # 1. Attempt Live LLM Generation if configured
        if self.provider == "gemini" and self.gemini_key:
            try:
                return await self._generate_with_gemini(path, findings_context)
            except Exception as e:
                logger.warning(f"Gemini attack path narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "openai" and self.openai_key:
            try:
                return await self._generate_with_openai(path, findings_context)
            except Exception as e:
                logger.warning(f"OpenAI attack path narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "anthropic" and self.anthropic_key:
            try:
                return await self._generate_with_anthropic(path, findings_context)
            except Exception as e:
                logger.warning(f"Anthropic attack path narrative generation failed: {e}. Falling back to heuristic.")

        elif self.provider == "ollama":
            try:
                return await self._generate_with_ollama(path, findings_context)
            except Exception as e:
                err_detail = str(e) or type(e).__name__
                logger.warning(f"Ollama attack path narrative generation failed ({err_detail}). Falling back to heuristic.")

        # 2. High-Fidelity Deterministic Fallback Heuristic
        return self._generate_offline_heuristic(path, findings_context)

    def generate_narrative_sync(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        """Synchronous version for offline/CLI workflows."""
        return self._generate_offline_heuristic(path, findings_context)

    @staticmethod
    def _normalize_parsed_payload(parsed: Dict[str, Any]) -> Dict[str, Any]:
        """Ensure LLM outputs conforming to nested dicts or varied formats are converted to schema types."""
        if isinstance(parsed.get("detection_guidance"), (dict, list)):
            parsed["detection_guidance"] = json.dumps(parsed["detection_guidance"], indent=2)
        if isinstance(parsed.get("step_by_step_walkthrough"), str):
            parsed["step_by_step_walkthrough"] = [s.strip() for s in parsed["step_by_step_walkthrough"].split("\n") if s.strip()]
        return parsed

    async def _generate_with_gemini(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        user_prompt = build_attack_path_user_prompt(path, findings_context)
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.gemini_key}"

        body = {
            "system_instruction": {"parts": [{"text": SYSTEM_ATTACK_PATH_PROMPT}]},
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
            return AttackPathNarrative.model_validate(self._normalize_parsed_payload(parsed))

    async def _generate_with_openai(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        user_prompt = build_attack_path_user_prompt(path, findings_context)
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        url = "https://api.openai.com/v1/chat/completions"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_ATTACK_PATH_PROMPT},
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
            return AttackPathNarrative.model_validate(self._normalize_parsed_payload(parsed))

    async def _generate_with_anthropic(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        user_prompt = build_attack_path_user_prompt(path, findings_context)
        model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")
        headers = {
            "x-api-key": self.anthropic_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        body = {
            "model": model,
            "max_tokens": 2048,
            "system": SYSTEM_ATTACK_PATH_PROMPT,
            "messages": [{"role": "user", "content": user_prompt}]
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post("https://api.anthropic.com/v1/messages", json=body, headers=headers)
            resp.raise_for_status()
            content = resp.json()["content"][0]["text"]
            parsed = json.loads(content)
            return AttackPathNarrative.model_validate(self._normalize_parsed_payload(parsed))

    async def _generate_with_ollama(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        user_prompt = build_attack_path_user_prompt(path, findings_context)
        model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
        url = f"{self.ollama_host}/api/chat"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_ATTACK_PATH_PROMPT},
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
                return AttackPathNarrative.model_validate(self._normalize_parsed_payload(parsed))

    def _generate_offline_heuristic(
        self,
        path: AttackPath,
        findings_context: Dict[str, Any]
    ) -> AttackPathNarrative:
        """High-fidelity deterministic breach narrative heuristic."""
        hops = path.hops
        first_hop = hops[0] if hops else None
        last_hop = hops[-1] if hops else None

        has_cache_hop = any(
            "cache" in (h.asset or "").lower() or "redis" in (h.title or "").lower()
            for h in hops[1:-1]
        )

        # 1. Executive Scenario
        if "Log4j" in path.title:
            if has_cache_hop:
                pivot_phrase = "pivots through unprotected internal cache infrastructure, and "
            else:
                pivot_phrase = "and directly "
            exec_scenario = (
                f"An external adversary leverages a remote code execution vulnerability on {first_hop.asset if first_hop else 'the perimeter'}, "
                f"{pivot_phrase}exfiltrates restricted customer PII exports from {path.target_crown_jewel}."
            )
        elif "SSRF" in path.title:
            exec_scenario = (
                f"An attacker submits a weaponized webhook URL to {first_hop.asset if first_hop else 'the ingress service'}, "
                f"abusing internal trust boundaries to manipulate cross-tenant invoices on {path.target_crown_jewel} via broken authorization."
            )
        elif "Deserialization" in path.title or "Pickle" in path.title:
            exec_scenario = (
                f"An adversary injects a malicious serialized payload into session cookies on {first_hop.asset if first_hop else 'legacy web portal'}, "
                f"achieving arbitrary shell execution and executing unauthenticated cluster API commands against {path.target_crown_jewel}."
            )
        elif "Secrets" in path.title or "Secret" in path.title:
            exec_scenario = (
                f"Exposed cloud and payment credentials extracted from public client bundles allow an attacker to bypass perimeter security "
                f"and directly query confidential object storage on {path.target_crown_jewel}."
            )
        elif "Traffic" in path.title or "TLS" in path.title:
            exec_scenario = (
                f"Adversary sniffing weak transit ciphers intercepts authentication tokens, abuses forged JWT tokens with algorithm 'none', "
                f"and executes unauthorized multi-tenant queries against {path.target_crown_jewel}."
            )
        elif "XSS" in path.title:
            exec_scenario = (
                f"Stored script injection on customer portal steals session tokens and leverages permissive cross-origin resource sharing (CORS) "
                f"to execute authenticated backend transactions on {path.target_crown_jewel}."
            )
        else:
            exec_scenario = (
                f"Adversary begins with initial access on {first_hop.asset if first_hop else 'perimeter'}, progresses through "
                f"{len(hops)} interconnected vulnerabilities, and culminates in unauthorized impact on {path.target_crown_jewel}."
            )

        # 2. Step-by-Step Walkthrough
        walkthrough: List[str] = []
        for h in hops:
            finding = findings_context.get(h.finding_id, {})
            step_desc = (
                f"Hop {h.step_number} [{h.stage}] on {h.asset} ({h.mitre_technique_id} - {h.mitre_technique_name}): "
                f"Adversary exploits '{h.title}'. Prerequisite: {h.prerequisites}. "
                f"Attacker Gain: {h.attacker_gain}."
            )
            walkthrough.append(step_desc)

        # 3. Choke-Point Justification
        choke_justification = (
            f"Remediating {path.choke_point_finding_id} on {path.choke_point_asset} represents the single highest-leverage defensive action. "
            f"{path.choke_point_rationale} Without this pivot point or ingress capability, the attacker cannot bridge into downstream zones, "
            f"permanently protecting {path.target_crown_jewel} regardless of downstream vulnerability status."
        )

        # 4. Detection Guidance
        if "Log4j" in path.title:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                "- WAF/Ingress Logs: Alert on regex `\\$\\{(jndi|lower|upper):(ldap|rmi|dns)://` in User-Agent, X-Api-Version, or Authorization headers.\n"
                "- Host Telemetry: Alert on unexpected child processes spawned by java runtime (e.g. `sh`, `bash`, `cmd.exe`, `powershell`).\n"
                "- Network Egress: Monitor for unauthorized outbound TCP connections on ports 389, 636, 1099, 1389, or 6379 from web application tiers."
            )
        elif "SSRF" in path.title:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                "- Webhook / Proxy Logs: Alert on webhook destination URLs resolving to RFC 1918 private subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or AWS metadata 169.254.169.254.\n"
                "- Microservice Logs: Flag sudden volume spikes in internal GET /api/v1/invoices requests with mismatched tenant credentials."
            )
        elif "Deserialization" in path.title or "Pickle" in path.title:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                "- Web Server Telemetry: Inspect base64-encoded cookie payloads for Python pickle opcode markers (e.g. `cos\\nsystem`, `cposix\\nsystem`).\n"
                "- Container/Host EDR: Detect unauthorized exec calls to `kubectl` or unauthorized TCP handshakes to port 10250."
            )
        elif "Secrets" in path.title or "Secret" in path.title:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                "- CloudTrail / GCP Audit: Query for API calls made using newly active programmatic tokens from residential or VPN egress IPs.\n"
                "- Cloud Storage Logs: Alert on bulk `GetObject` or `ListBucket` operations on production data archives."
            )
        elif "Traffic" in path.title or "TLS" in path.title:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                "- Edge Ingress: Query TLS handshake logs for cipher suites containing `DES-CBC3` or protocol versions TLSv1.0/TLSv1.1.\n"
                "- API Gateway: Detect JWT headers containing `\"alg\": \"none\"` or empty signature segments."
            )
        else:
            detection_guidance = (
                "SIEM/EDR Hunting Rules:\n"
                f"- Centralized Logging: Correlate sequential security alerts occurring across {path.hops[0].asset if hops else 'source'} "
                f"and {path.target_crown_jewel} within a 1-hour time window.\n"
                "- EDR: Inspect network connection telemetry linking public ingress processes directly to internal VPC ports."
            )

        return AttackPathNarrative(
            executive_scenario=exec_scenario,
            step_by_step_walkthrough=walkthrough,
            choke_point_justification=choke_justification,
            detection_guidance=detection_guidance
        )
