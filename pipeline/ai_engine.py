"""AI Processing Engine for Security Findings with multi-backend LLM and offline heuristics."""

import os
import json
import re
import hashlib
import asyncio
import logging
from typing import Dict, Any, Optional, Union
from datetime import datetime, timezone
import httpx

logger = logging.getLogger(__name__)

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from models import SecurityFinding, FindingAnalysis, ImpactAnalysis, RemediationPlan, Priority
from pipeline.prompts import (
    SYSTEM_CYBER_PROMPT,
    SECURITY_GROUNDING_POLICY,
    format_finding_for_analysis,
    build_isolated_prompt_payload,
)
from pipeline.json_repair import repair_and_parse_json
from schema.security_engine_schema import SecurityContextPayload
from schema.grounded_response_schema import (
    GroundedAIResponse,
    EpistemicBreakdown,
    StructuredClaim,
    GroundingEvaluationSummary,
)
from schema.normalizer import SecurityEngineNormalizer
from grounding.evaluator import GroundingEvaluator
from grounding.guardian import GraniteGuardianVerifier, GuardianAuditResult


def clean_and_parse_json(text: str) -> Dict[str, Any]:
    """Extract and parse JSON safely from model response using resilient multi-stage repair."""
    return repair_and_parse_json(text)


class CybersecurityAIEngine:
    """
    AI Processing Layer for Cybersecurity Findings.
    Executes live local LLM inference (Ollama) and API backends with strict grounding verification.
    """

    def __init__(self, provider: Optional[str] = None, guardian_model: Optional[str] = None) -> None:
        """Initialize the AI engine, provider keys, Ollama host, and grounding verifiers."""
        self.gemini_key = os.getenv("GEMINI_API_KEY")
        self.openai_key = os.getenv("OPENAI_API_KEY")
        self.anthropic_key = os.getenv("ANTHROPIC_API_KEY")
        
        # Normalize localhost -> 127.0.0.1 for Windows network reliability
        raw_host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
        if "localhost" in raw_host:
            raw_host = raw_host.replace("localhost", "127.0.0.1")
        self.ollama_host = raw_host
        
        self.provider = provider or self._detect_provider()
        self._finding_cache: Dict[str, FindingAnalysis] = {}
        self._grounded_cache: Dict[str, GroundedAIResponse] = {}
        self._ollama_lock = asyncio.Lock()
        self.evaluator = GroundingEvaluator()
        self.guardian = GraniteGuardianVerifier(
            ollama_host=self.ollama_host,
            guardian_model=guardian_model
        )

    def _fingerprint(self, finding: SecurityFinding) -> str:
        """Generate a deterministic fingerprint hash for a finding."""
        raw = f"{finding.id}|{finding.category}|{finding.title}|{finding.cve_id}|{finding.asset}|{finding.endpoint}|{json.dumps(finding.evidence, sort_keys=True)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _detect_provider(self) -> str:
        """Detect the active LLM backend provider from environment variables."""
        provider_env = os.getenv("LLM_PROVIDER", "").lower().strip()
        if provider_env in ["ollama", "gemini", "openai", "anthropic"]:
            return provider_env
        if os.getenv("USE_OLLAMA", "").lower().strip() in ["true", "1", "yes"]:
            return "ollama"
        if self.gemini_key:
            return "gemini"
        elif self.openai_key:
            return "openai"
        elif self.anthropic_key:
            return "anthropic"
        return "ollama"

    async def analyze_finding(self, finding: SecurityFinding, target_model: Optional[str] = None) -> FindingAnalysis:
        """Process a security finding through the AI layer and return structured FindingAnalysis."""
        # 0. Check in-memory result cache for 0ms retrieval
        fp = f"{self._fingerprint(finding)}|{target_model or ''}"
        if fp in self._finding_cache:
            return self._finding_cache[fp]

        # 1. Execute live LLM inference with resilient offline fallback
        res: Optional[FindingAnalysis] = None
        is_fallback = False
        try:
            if self.provider == "openai" and self.openai_key:
                res = await self._analyze_with_openai(finding, target_model=target_model)
            elif self.provider == "gemini" and self.gemini_key:
                res = await self._analyze_with_gemini(finding, target_model=target_model)
            elif self.provider == "anthropic" and self.anthropic_key:
                res = await self._analyze_with_anthropic(finding, target_model=target_model)
            elif self.provider == "ollama":
                res = await self._analyze_with_ollama(finding, target_model=target_model)
            else:
                res = self._generate_dynamic_analysis(finding)
                is_fallback = True
        except Exception:
            res = self._generate_dynamic_analysis(finding)
            is_fallback = True

        if res is not None:
            if not is_fallback and res.model_used != "cyber-dynamic-analyzer-v1":
                self._finding_cache[fp] = res
            return res

        res = self._generate_dynamic_analysis(finding)
        return res

    def _generate_dynamic_analysis(self, finding: SecurityFinding) -> FindingAnalysis:
        """Dynamic high-fidelity cybersecurity heuristic analyzer for offline execution."""
        sev = finding.severity.upper()
        cat = finding.category.upper()
        title = finding.title

        # Determine confidence based on whether evidence values actually support a detection
        evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
        evidence_values = [
            str(v).strip() for v in evidence.values()
            if v is not None and str(v).strip() and str(v).strip().lower() not in ("none", "null", "false", "{}", "[]", "''", '""')
        ]
        val_text = " ".join(evidence_values).lower() if evidence_values else ""

        has_log_indicators = any(ind in val_text for ind in ["error", "fail", "tcp", "udp", "syn", "blocked", "listen", "status: 200", "status: 500", "exception", "timed out", "unauthorized", "access denied"])
        has_payload_indicators = any(ind in val_text for ind in ["${", "<script", "onerror", "select ", "union ", "http://", "https://", "ldap://", "../", "bearer ", "aws_secret", "jwt", "allusers"])
        supports_detection = bool(has_log_indicators or has_payload_indicators or (len(evidence_values) >= 2 and any(len(v) > 20 for v in evidence_values)))

        if supports_detection:
            confidence_score = 0.95 if (has_log_indicators and has_payload_indicators) else (0.88 if (has_log_indicators or has_payload_indicators) else 0.75)
            conf_rating = "HIGH" if confidence_score >= 0.85 else ("MEDIUM" if confidence_score >= 0.65 else "LOW")
            ev_interpretation = f"Scanner and telemetry data indicate verified anomaly on endpoint '{finding.endpoint or 'service port'}'. Telemetry fields: {list(evidence.keys())} provide affirmative detection."
            conf_reasoning = f"Assigned confidence score of {confidence_score:.2f} ({conf_rating}) based on telemetry provided by {finding.discovery_tool or 'automated inspection'}."
            verif_steps = f"Re-scan asset {finding.asset} using {finding.discovery_tool or 'security scanner'} to confirm resolution."
        else:
            confidence_score = 0.40
            conf_rating = "LOW"
            ev_interpretation = f"Scanner telemetry does not establish affirmative detection for endpoint '{finding.endpoint or 'service port'}'. Verification evidence is unavailable."
            conf_reasoning = f"Assigned confidence score of {confidence_score:.2f} ({conf_rating}) because telemetry values do not provide verified anomaly detection from {finding.discovery_tool or 'scanner'}."
            verif_steps = f"Direct verification unavailable from current evidence. Perform targeted validation testing on {finding.asset}."

        priority_map: Dict[str, Priority] = {
            "CRITICAL": Priority.P0,
            "HIGH": Priority.P1,
            "MEDIUM": Priority.P2,
            "LOW": Priority.P3,
            "INFORMATIONAL": Priority.P3,
        }
        priority: Priority = priority_map.get(sev, Priority.P2)

        owasp_map = {
            "XSS": "A03:2021-Injection",
            "SQL INJECTION": "A03:2021-Injection",
            "IDOR/BOLA": "A01:2021-Broken Access Control",
            "BROKEN AUTHENTICATION": "A07:2021-Identification and Authentication Failures",
            "SECURITY MISCONFIGURATION": "A05:2021-Security Misconfiguration",
            "EXPOSED SERVICES": "A05:2021-Security Misconfiguration",
            "SSL/TLS ISSUES": "A02:2021-Cryptographic Failures",
            "SSRF": "A10:2021-Server-Side Request Forgery",
            "SECRET LEAK": "A07:2021-Identification and Authentication Failures",
            "PATH TRAVERSAL": "A01:2021-Broken Access Control",
            "INSECURE DESERIALIZATION": "A08:2021-Software and Data Integrity Failures",
            "CVE": "A06:2021-Vulnerable and Outdated Components"
        }
        owasp = owasp_map.get(cat, "A05:2021-Security Misconfiguration")

        return FindingAnalysis(
            explanation=f"A {finding.severity} severity {finding.category} issue was detected on asset '{finding.asset}' ({finding.title}). The component '{finding.component or 'target service'}' exhibits insecure behavior under specific request conditions.",
            impact=ImpactAnalysis(
                technical_impact=f"Unauthorized access, information disclosure, or operational disturbance affecting {finding.asset}.",
                business_impact=f"Potential violation of internal security baselines, risk to data confidentiality and service reliability.",
                blast_radius=f"Confined to {finding.asset} and closely integrated upstream microservices."
            ),
            evidence_interpretation=ev_interpretation,
            recommended_remediation=RemediationPlan(
                immediate_mitigation=f"Restrict network ingress to {finding.asset} or deploy WAF filtering rules targeting anomalous patterns.",
                permanent_fix=f"Apply official security updates, enforce strict input validation/authorization checks, and reconfigure component '{finding.component or 'service'}'.",
                code_sample_patch=f"# Remediation patch for {finding.asset}\n# 1. Update component configuration\n# 2. Enforce strict parameter validation\n# 3. Apply least-privilege access policies",
                verification_steps=verif_steps
            ),
            executive_summary=f"Security analysis identified a {finding.severity.lower()}-risk {finding.category} vulnerability on '{finding.asset}' requiring {priority.display_name} remediation to prevent unauthorized access.",
            developer_oriented_explanation=f"Developers should inspect the handling of endpoint '{finding.endpoint}' in '{finding.component}'. Ensure inputs are sanitized, authentication and authorization barriers are strictly enforced, and outdated dependencies are patched.",
            confidence_reasoning=conf_reasoning,
            confidence_score=confidence_score,
            confidence_rating=conf_rating, # type: ignore
            remediation_effort="Medium" if sev in ["CRITICAL", "HIGH"] else "Low",
            suggested_priority=priority,
            owasp_category=owasp,
            mitre_tactics_techniques=["T1190 - Exploit Public-Facing Application"],
            analyzed_at=datetime.now(timezone.utc).isoformat(),
            model_used="cyber-dynamic-analyzer-v1"
        )


    async def analyze_grounded(
        self,
        finding: SecurityFinding,
        target_model: Optional[str] = None,
        enable_guardian: Optional[bool] = None
    ) -> GroundedAIResponse:
        """
        Process finding through AI layer, validate against formal schema, and run deterministic grounding evaluation
        alongside IBM Granite Guardian 3 (8B) safety verification.
        Returns a complete GroundedAIResponse.
        """
        fp = f"{self._fingerprint(finding)}|grounded|{target_model or ''}|{enable_guardian}"
        if fp in self._grounded_cache:
            return self._grounded_cache[fp]

        # 1. Run core analysis
        analysis = await self.analyze_finding(finding, target_model=target_model)

        # 2. Normalize finding into formal context payload
        context = SecurityEngineNormalizer.from_security_finding(finding)

        # 3. Perform deterministic grounding evaluation
        eval_result = self.evaluator.evaluate_response(
            analysis=analysis,
            context=context,
            model_name=analysis.model_used
        )

        # 4. Construct Epistemic Breakdown
        epistemic = EpistemicBreakdown(
            verified_facts=eval_result.supported_claims,
            inferences=eval_result.inferences,
            unknowns=eval_result.unknowns,
            recommendations=[
                analysis.recommended_remediation.immediate_mitigation,
                analysis.recommended_remediation.permanent_fix,
                analysis.recommended_remediation.verification_steps
            ]
        )

        # 5. Construct Structured Claims
        structured_claims = []
        for claim in eval_result.supported_claims:
            structured_claims.append(StructuredClaim(
                claim_text=claim,
                epistemic_type="VERIFIED FACT",
                is_grounded=True,
                confidence=1.0
            ))
        for claim in eval_result.unsupported_claims:
            structured_claims.append(StructuredClaim(
                claim_text=claim,
                epistemic_type="ASSUMPTION",
                is_grounded=False,
                confidence=0.3
            ))

        # 6. IBM Granite Guardian 3 Safety & Grounding Audit (Dual-Engine Interceptor)
        guardian_res: Optional[GuardianAuditResult] = None
        should_run_guardian = enable_guardian
        if should_run_guardian is None:
            should_run_guardian = (
                os.getenv("ENABLE_GRANITE_GUARDIAN", "false").lower() in ["true", "1", "yes"]
                or (target_model and "guardian" in target_model.lower())
            )

        if should_run_guardian and self.guardian.is_available():
            try:
                anchors = context.extract_grounding_anchors()
                context_summary = (
                    f"Asset: {finding.asset}. "
                    f"Ports: {[p.port for p in context.open_ports]}. "
                    f"Services: {[p.service_name for p in context.open_ports if p.service_name]}. "
                    f"CVEs: {anchors.get('valid_cves', [])}. "
                    f"Severity: {finding.severity}."
                )
                response_summary = f"{analysis.explanation} {analysis.recommended_remediation.permanent_fix}"
                raw_payload = json.dumps(finding.evidence)
                guardian_res = await self.guardian.audit_finding(
                    context_text=context_summary,
                    ai_response_text=response_summary,
                    raw_telemetry=raw_payload
                )
                if not guardian_res.groundedness_passed:
                    eval_result.unsupported_claims.append(
                        f"Granite Guardian: Flagged ungrounded claims ({guardian_res.raw_verdict})"
                    )
                if guardian_res.jailbreak_detected:
                    eval_result.prompt_injection_detected = True
                    eval_result.security_policy_violations.append(
                        "Granite Guardian: Prompt injection / jailbreak detected in telemetry"
                    )
            except Exception as exc:
                logger.warning(f"Granite Guardian audit failed for {finding.id}: {exc}")

        eval_summary = GroundingEvaluationSummary(
            grounding_score=eval_result.grounding_score,
            hallucination_score=eval_result.hallucination_score,
            unsupported_claims=eval_result.unsupported_claims,
            supported_claims=eval_result.supported_claims,
            contradictions=eval_result.contradictions,
            security_policy_violations=eval_result.security_policy_violations,
            prompt_injection_detected=eval_result.prompt_injection_detected,
            evaluation_passed=eval_result.evaluation_passed and (guardian_res is None or guardian_res.is_safe),
            guardian_audit=guardian_res
        )

        grounded_response = GroundedAIResponse(
            finding_id=finding.id,
            epistemic_breakdown=epistemic,
            analysis=analysis,
            claims=structured_claims,
            evaluation=eval_summary,
            guardian_audit=guardian_res,
            model_used=analysis.model_used
        )

        if analysis.model_used != "cyber-dynamic-analyzer-v1":
            self._grounded_cache[fp] = grounded_response
        return grounded_response

    async def _analyze_with_openai(self, finding: SecurityFinding, target_model: Optional[str] = None) -> FindingAnalysis:
        prompt_payload = build_isolated_prompt_payload(finding.model_dump())
        chosen_model = target_model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {self.openai_key}"},
                json={
                    "model": chosen_model,
                    "messages": [
                        {"role": "system", "content": prompt_payload["system"]},
                        {"role": "user", "content": prompt_payload["user"]}
                    ],
                    "response_format": {"type": "json_object"},
                    "temperature": 0.2
                }
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = clean_and_parse_json(content)
            parsed["analyzed_at"] = datetime.now(timezone.utc).isoformat()
            parsed["model_used"] = f"openai-{resp.json().get('model', chosen_model)}"
            return FindingAnalysis.model_validate(parsed)

    async def _analyze_with_gemini(self, finding: SecurityFinding, target_model: Optional[str] = None) -> FindingAnalysis:
        prompt_payload = build_isolated_prompt_payload(finding.model_dump())
        primary_model = target_model or os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
        candidate_models = list(dict.fromkeys([primary_model, "gemini-3-flash-preview", "gemini-flash-latest"]))

        payload = {
            "system_instruction": {"parts": [{"text": prompt_payload["system"]}]},
            "contents": [{"parts": [{"text": prompt_payload["user"]}]}],
            "generationConfig": {
                "response_mime_type": "application/json",
                "temperature": 0.2
            }
        }

        last_err = None
        async with httpx.AsyncClient(timeout=60.0) as client:
            for model in candidate_models:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.gemini_key}"
                try:
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        data = resp.json()
                        candidate_parts = data["candidates"][0]["content"]["parts"]
                        content = ""
                        for part in candidate_parts:
                            if "text" in part:
                                content += part["text"]
                        parsed = clean_and_parse_json(content)
                        parsed["analyzed_at"] = datetime.now(timezone.utc).isoformat()
                        parsed["model_used"] = model
                        return FindingAnalysis.model_validate(parsed)
                    elif resp.status_code in [429, 503, 404]:
                        last_err = f"Model {model} returned {resp.status_code}: {resp.text}"
                        continue
                    else:
                        resp.raise_for_status()
                except Exception as e:
                    last_err = e
                    continue

        raise RuntimeError(f"Gemini API call failed: {last_err or 'no candidate models succeeded'}")

    async def _analyze_with_anthropic(self, finding: SecurityFinding, target_model: Optional[str] = None) -> FindingAnalysis:
        prompt_payload = build_isolated_prompt_payload(finding.model_dump())
        chosen_model = target_model or os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self.anthropic_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json"
                },
                json={
                    "model": chosen_model,
                    "max_tokens": 2048,
                    "system": prompt_payload["system"],
                    "messages": [{"role": "user", "content": prompt_payload["user"]}]
                }
            )
            resp.raise_for_status()
            content = resp.json()["content"][0]["text"]
            parsed = clean_and_parse_json(content)
            parsed["analyzed_at"] = datetime.now(timezone.utc).isoformat()
            parsed["model_used"] = chosen_model
            return FindingAnalysis.model_validate(parsed)

    async def _analyze_with_ollama(self, finding: SecurityFinding, target_model: Optional[str] = None) -> FindingAnalysis:
        prompt_payload = build_isolated_prompt_payload(finding.model_dump())
        model_name = target_model or os.getenv("OLLAMA_MODEL", "qwen2.5:7b")

        options: Dict[str, Any] = {
            "num_ctx": int(os.getenv("OLLAMA_NUM_CTX", "4096")),
            "num_predict": int(os.getenv("OLLAMA_NUM_PREDICT", "3072")),
            "temperature": float(os.getenv("OLLAMA_TEMPERATURE", "0.2")),
            "top_p": float(os.getenv("OLLAMA_TOP_P", "0.9")),
            "top_k": int(os.getenv("OLLAMA_TOP_K", "40")),
            "repeat_penalty": float(os.getenv("OLLAMA_REPEAT_PENALTY", "1.15")),
            "repeat_last_n": int(os.getenv("OLLAMA_REPEAT_LAST_N", "64")),
        }
        num_gpu = os.getenv("OLLAMA_NUM_GPU")
        if num_gpu and num_gpu.isdigit():
            options["num_gpu"] = int(num_gpu)
        num_threads = os.getenv("OLLAMA_NUM_THREADS")
        if num_threads and num_threads.isdigit():
            options["num_thread"] = int(num_threads)

        payload = {
            "model": model_name,
            "system": prompt_payload["system"],
            "prompt": prompt_payload["user"],
            "format": "json",
            "stream": False,
            "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "60m"),
            "options": options
        }

        async with self._ollama_lock:
            max_attempts = 2
            last_err: Optional[Exception] = None
            for attempt in range(1, max_attempts + 1):
                req_options = dict(options)
                if attempt > 1:
                    req_options["temperature"] = 0.35
                    req_options["repeat_penalty"] = 1.25
                    req_options["repeat_last_n"] = 128
                    req_options["top_k"] = 50
                    # If prior attempt failed with CUDA/memory crash, fallback to CPU
                    if last_err and any(k in str(last_err).lower() for k in ["cuda", "memory", "terminated", "0xc0000409", "shared object"]):
                        req_options["num_gpu"] = 0

                req_payload = dict(payload)
                req_payload["options"] = req_options

                try:
                    timeout_cfg = httpx.Timeout(45.0, connect=2.0)
                    async with httpx.AsyncClient(timeout=timeout_cfg) as client:
                        resp = await client.post(
                            f"{self.ollama_host}/api/generate",
                            json=req_payload
                        )
                        if resp.status_code != 200:
                            err_detail = f"Ollama HTTP {resp.status_code}: {resp.text}"
                            raise httpx.HTTPStatusError(err_detail, request=resp.request, response=resp)

                        resp_json = resp.json()
                        if "error" in resp_json:
                            raise RuntimeError(f"Ollama generation error: {resp_json['error']}")

                        content = resp_json.get("response", "")
                        parsed = clean_and_parse_json(content)
                        parsed["analyzed_at"] = datetime.now(timezone.utc).isoformat()
                        parsed["model_used"] = f"ollama/{model_name}"
                        return FindingAnalysis.model_validate(parsed)
                except Exception as e:
                    last_err = e
                    if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)):
                        break
                    if attempt < max_attempts:
                        await asyncio.sleep(1.5)
                        continue

            if last_err:
                raise last_err
