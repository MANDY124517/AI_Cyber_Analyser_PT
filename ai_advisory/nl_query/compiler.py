from __future__ import annotations
import os
import re
import json
import asyncio
import logging
from typing import Dict, Any, List, Optional, Literal
import httpx

from ..models import (
    FilterOperator,
    FilterField,
    FilterClause,
    StructuredFilterQuery,
)
from .prompts import SYSTEM_NL_QUERY_PROMPT, build_nl_query_prompt

logger = logging.getLogger("ai_advisory.nl_query.compiler")


def _clean_json_str(text: str) -> str:
    """Extract and sanitize raw JSON payload from potentially fenced LLM string."""
    s = text.strip()
    s = re.sub(r"^```(?:json)?\s*", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\s*```$", "", s)
    match = re.search(r"(\{.*\})", s, re.DOTALL)
    if match:
        return match.group(1).strip()
    return s.strip()


class NLQueryCompiler:
    """
    Schema-constrained Natural Language Query Compiler.
    Translates plain English security analyst queries into formal Filter ASTs
    (StructuredFilterQuery) using live LLMs with a 100% deterministic offline heuristic fallback.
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

    async def compile(self, user_query: str) -> StructuredFilterQuery:
        """Compile user natural language string into a StructuredFilterQuery AST."""
        if not user_query or not user_query.strip():
            return StructuredFilterQuery(
                raw_query="",
                logical_operator="AND",
                clauses=[],
                explanation="Empty query: matches all active findings.",
                sort_by=None,
                sort_order="DESC",
                limit=None
            )

        # 1. Attempt Live LLM Generation if configured
        if self.provider == "gemini" and self.gemini_key:
            try:
                return await self._compile_with_gemini(user_query)
            except Exception as e:
                logger.warning(f"Gemini query compilation failed: {e}. Falling back to heuristic.")

        elif self.provider == "openai" and self.openai_key:
            try:
                return await self._compile_with_openai(user_query)
            except Exception as e:
                logger.warning(f"OpenAI query compilation failed: {e}. Falling back to heuristic.")

        elif self.provider == "anthropic" and self.anthropic_key:
            try:
                return await self._compile_with_anthropic(user_query)
            except Exception as e:
                logger.warning(f"Anthropic query compilation failed: {e}. Falling back to heuristic.")

        elif self.provider == "ollama":
            try:
                return await self._compile_with_ollama(user_query)
            except Exception as e:
                err_detail = str(e) or type(e).__name__
                logger.warning(f"Ollama query compilation failed ({err_detail}). Falling back to heuristic.")

        # 2. Deterministic High-Fidelity Heuristic Compilation
        return self._heuristic_compile(user_query)

    def compile_sync(self, user_query: str) -> StructuredFilterQuery:
        """Synchronous compilation for CLI and offline environments."""
        return self._heuristic_compile(user_query)

    async def _compile_with_gemini(self, user_query: str) -> StructuredFilterQuery:
        prompt = build_nl_query_prompt(user_query)
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.gemini_key}"

        body = {
            "system_instruction": {"parts": [{"text": SYSTEM_NL_QUERY_PROMPT}]},
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"response_mime_type": "application/json", "temperature": 0.1}
        }
        timeout_cfg = httpx.Timeout(20.0, connect=3.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                raise ValueError("Gemini returned empty candidate response")
            text = candidates[0].get("content", {}).get("parts", [{}])[0].get("text", "{}")
            parsed = json.loads(_clean_json_str(text))
            return self._validate_and_normalize(parsed, user_query)

    async def _compile_with_openai(self, user_query: str) -> StructuredFilterQuery:
        prompt = build_nl_query_prompt(user_query)
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        url = "https://api.openai.com/v1/chat/completions"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_NL_QUERY_PROMPT},
                {"role": "user", "content": prompt}
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.1
        }
        headers = {"Authorization": f"Bearer {self.openai_key}"}
        timeout_cfg = httpx.Timeout(20.0, connect=3.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            choices = data.get("choices") or []
            if not choices:
                raise ValueError("OpenAI returned empty choices response")
            content = choices[0].get("message", {}).get("content", "{}")
            parsed = json.loads(_clean_json_str(content))
            return self._validate_and_normalize(parsed, user_query)

    async def _compile_with_anthropic(self, user_query: str) -> StructuredFilterQuery:
        prompt = build_nl_query_prompt(user_query)
        model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")
        url = "https://api.anthropic.com/v1/messages"

        body = {
            "model": model,
            "max_tokens": 1024,
            "system": SYSTEM_NL_QUERY_PROMPT,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
        }
        headers = {
            "x-api-key": self.anthropic_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        timeout_cfg = httpx.Timeout(20.0, connect=3.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            blocks = data.get("content") or []
            text = blocks[0].get("text", "{}") if blocks else "{}"
            parsed = json.loads(_clean_json_str(text))
            return self._validate_and_normalize(parsed, user_query)

    async def _compile_with_ollama(self, user_query: str) -> StructuredFilterQuery:
        prompt = build_nl_query_prompt(user_query)
        model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
        url = f"{self.ollama_host}/api/chat"

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_NL_QUERY_PROMPT},
                {"role": "user", "content": prompt}
            ],
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.1}
        }
        timeout_cfg = httpx.Timeout(45.0, connect=5.0)
        async with self.ollama_lock:
            async with httpx.AsyncClient(timeout=timeout_cfg) as client:
                resp = await client.post(url, json=body)
                resp.raise_for_status()
                data = resp.json()
                content = data.get("message", {}).get("content", "{}")
                parsed = json.loads(_clean_json_str(content))
                return self._validate_and_normalize(parsed, user_query)

    def _validate_and_normalize(self, parsed: Dict[str, Any], raw_query: str) -> StructuredFilterQuery:
        """Validate, map synonyms, and normalize LLM JSON into StructuredFilterQuery."""
        if not isinstance(parsed, dict):
            parsed = {}

        if not parsed.get("raw_query"):
            parsed["raw_query"] = raw_query
        if not parsed.get("explanation"):
            parsed["explanation"] = f"Filter compiled from query: {raw_query}"

        # Normalize logical operator
        lop = str(parsed.get("logical_operator", "AND")).strip().upper()
        parsed["logical_operator"] = "OR" if lop == "OR" else "AND"

        # Normalize sort order
        so = str(parsed.get("sort_order", "DESC")).strip().upper()
        parsed["sort_order"] = "ASC" if so == "ASC" else "DESC"

        # Field synonyms dictionary
        field_synonyms = {
            "cvss": "cvss_score",
            "epss": "epss_score",
            "epss_percent": "epss_percentile",
            "kev": "cisa_kev_listed",
            "cisa_kev": "cisa_kev_listed",
            "cisa": "cisa_kev_listed",
            "risk": "composite_risk_score",
            "risk_score": "composite_risk_score",
            "composite_risk": "composite_risk_score",
            "id": "finding_id",
            "cve": "cve_id",
            "priority": "priority_tier",
            "ssvc": "ssvc_decision",
            "env": "environment"
        }

        # Operator synonyms dictionary
        operator_synonyms = {
            "=": "EQ",
            "==": "EQ",
            "!=": "NEQ",
            "<>": "NEQ",
            ">": "GT",
            ">=": "GTE",
            "<": "LT",
            "<=": "LTE",
            "like": "CONTAINS",
            "contains": "CONTAINS",
            "in": "IN",
            "not in": "NOT_IN",
            "not_in": "NOT_IN",
            "between": "BETWEEN"
        }

        # Normalize clauses
        normalized_clauses = []
        raw_clauses = parsed.get("clauses")
        if raw_clauses is None:
            raw_clauses = []
        elif not isinstance(raw_clauses, list):
            raise ValueError("Malformed parsed clauses from LLM: clauses is not a list")

        for c in raw_clauses:
            if not isinstance(c, dict) or "field" not in c or "value" not in c:
                raise ValueError("Malformed clause in LLM response: missing field or value")

            f_raw = str(c.get("field", "")).strip().lower()
            f_norm = field_synonyms.get(f_raw, f_raw)

            op_raw = str(c.get("operator", "EQ")).strip().upper()
            op_norm = operator_synonyms.get(op_raw.lower(), op_raw)

            val = c.get("value")
            if f_norm == "severity" and isinstance(val, str):
                val = val.upper()
            elif f_norm == "severity" and isinstance(val, list):
                val = [str(v).upper() for v in val]
            elif f_norm == "cisa_kev_listed" and isinstance(val, str):
                val = val.lower() in ["true", "1", "yes"]

            normalized_clauses.append({
                    "field": f_norm,
                    "operator": op_norm,
                    "value": val
                })

        parsed["clauses"] = normalized_clauses
        return StructuredFilterQuery.model_validate(parsed)

    def _heuristic_compile(self, user_query: str) -> StructuredFilterQuery:
        """
        100% deterministic offline compiler parsing natural language queries
        using regex pattern matching and cybersecurity domain heuristics.
        """
        q = user_query.strip()
        q_lower = q.lower()
        clauses: List[FilterClause] = []
        explanation_parts: List[str] = []

        # 0. Explicit ID extraction (CVE-XXXX-XXXXX or SEC-XXX)
        cve_match = re.search(r"\b(cve-[0-9]{4}-[0-9]+)\b", q_lower)
        if cve_match:
            cve_val = cve_match.group(1).upper()
            clauses.append(FilterClause(field="cve_id", operator="CONTAINS", value=cve_val))
            explanation_parts.append(f"CVE ID is {cve_val}")

        id_match = re.search(r"\b(sec-[0-9]{3})\b", q_lower)
        if id_match:
            fid_val = id_match.group(1).upper()
            clauses.append(FilterClause(field="finding_id", operator="EQ", value=fid_val))
            explanation_parts.append(f"Finding ID is {fid_val}")

        # 1. Severity extraction
        if re.search(r"\b(critical\s+(?:and|or)\s+high|high\s+(?:and|or)\s+critical)\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="IN", value=["CRITICAL", "HIGH"]))
            explanation_parts.append("Severity is CRITICAL or HIGH")
        elif re.search(r"\bcritical\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="CRITICAL"))
            explanation_parts.append("Severity is CRITICAL")
        elif re.search(r"\bhigh\b", q_lower) and not re.search(r"\bhigh\s+(?:risk|epss|priority)\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="HIGH"))
            explanation_parts.append("Severity is HIGH")
        elif re.search(r"\bmedium\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="MEDIUM"))
            explanation_parts.append("Severity is MEDIUM")
        elif re.search(r"\blow\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="LOW"))
            explanation_parts.append("Severity is LOW")

        # 2. EPSS extraction
        epss_match = re.search(r"epss\s*(?:score)?\s*(>=|<=|>|<|==|=|greater than|above|over|higher than|less than|below)\s*([0-9]+(?:\.[0-9]+)?|\.[0-9]+)%?", q_lower)
        if epss_match:
            op_sym, val_str = epss_match.groups()
            val = float(val_str)
            if "%" in epss_match.group(0) or val > 1.0:
                val = val / 100.0

            if op_sym in [">=", "at least", "greater than or equal", "higher than or equal"]:
                operator: FilterOperator = "GTE"
            elif op_sym in ["<=", "less than or equal", "at most"]:
                operator = "LTE"
            elif op_sym in ["<", "below", "less than", "under"]:
                operator = "LT"
            elif op_sym in ["=", "=="]:
                operator = "EQ"
            else:
                operator = "GT"

            clauses.append(FilterClause(field="epss_score", operator=operator, value=round(val, 4)))
            explanation_parts.append(f"EPSS score {op_sym} {val:.2f}")
        elif "high epss" in q_lower:
            clauses.append(FilterClause(field="epss_score", operator="GTE", value=0.30))
            explanation_parts.append("EPSS score >= 0.30 (High probability of exploitation)")

        # 3. CISA KEV / Weaponization extraction
        if re.search(r"\b(not\s+in\s+(?:the\s+)?cisa\s*kev|not\s+in\s+kev|non-kev|not\s+kev|not\s+weaponized|unweaponized|not\s+actively\s+exploited|without\s+kev)\b", q_lower):
            clauses.append(FilterClause(field="cisa_kev_listed", operator="EQ", value=False))
            explanation_parts.append("Not listed in CISA KEV catalog")
        elif re.search(r"\b(cisa\s*kev|cisa-kev|kev|weaponized|in the wild|actively exploited)\b", q_lower):
            clauses.append(FilterClause(field="cisa_kev_listed", operator="EQ", value=True))
            explanation_parts.append("Listed in CISA Known Exploited Vulnerabilities (KEV) catalog")

        # 4. CVSS Score extraction
        cvss_match = re.search(r"cvss\s*(?:score)?\s*(>=|<=|>|<|==|=|greater than|above|over|below|less than)\s*([0-9]+(?:\.[0-9]+)?)", q_lower)
        if cvss_match:
            op_sym, val_str = cvss_match.groups()
            val = float(val_str)
            if op_sym in [">=", "at least", "greater than or equal"]:
                operator: FilterOperator = "GTE"
            elif op_sym in ["<=", "less than or equal", "at most"]:
                operator = "LTE"
            elif op_sym in ["<", "below", "less than", "under"]:
                operator = "LT"
            elif op_sym in ["=", "=="]:
                operator = "EQ"
            else:
                operator = "GT"

            clauses.append(FilterClause(field="cvss_score", operator=operator, value=val))
            explanation_parts.append(f"CVSS score {op_sym} {val}")

        # 5. Composite Risk Score extraction
        risk_match = re.search(r"(?:composite\s+)?risk\s*(?:score)?\s*(>=|<=|>|<|==|=|above|over|greater than|below|less than)\s*([0-9]+(?:\.[0-9]+)?)", q_lower)
        if risk_match:
            op_sym, val_str = risk_match.groups()
            val = float(val_str)
            if op_sym in [">=", "at least", "greater than or equal"]:
                operator: FilterOperator = "GTE"
            elif op_sym in ["<=", "less than or equal", "at most"]:
                operator = "LTE"
            elif op_sym in ["<", "below", "less than", "under"]:
                operator = "LT"
            elif op_sym in ["=", "=="]:
                operator = "EQ"
            else:
                operator = "GT"

            clauses.append(FilterClause(field="composite_risk_score", operator=operator, value=val))
            explanation_parts.append(f"Composite risk score {op_sym} {val}")
        elif "high risk" in q_lower:
            clauses.append(FilterClause(field="composite_risk_score", operator="GTE", value=80.0))
            explanation_parts.append("Composite risk score >= 80.0")

        # 6. Environment extraction
        if re.search(r"\b(prod|production)\b", q_lower):
            clauses.append(FilterClause(field="environment", operator="EQ", value="production"))
            explanation_parts.append("Environment is production")
        elif re.search(r"\b(staging|stage)\b", q_lower):
            clauses.append(FilterClause(field="environment", operator="EQ", value="staging"))
            explanation_parts.append("Environment is staging")
        elif re.search(r"\b(dev|development)\b", q_lower):
            clauses.append(FilterClause(field="environment", operator="EQ", value="development"))
            explanation_parts.append("Environment is development")
        elif re.search(r"\binternal\b", q_lower):
            clauses.append(FilterClause(field="environment", operator="CONTAINS", value="internal"))
            explanation_parts.append("Environment is internal")

        # 7. Priority Tier / SSVC extraction
        if re.search(r"\b(p0|immediate action|critical priority)\b", q_lower):
            clauses.append(FilterClause(field="priority_tier", operator="CONTAINS", value="P0"))
            explanation_parts.append("Priority is P0 (Immediate Action)")
        elif re.search(r"\b(p1|high priority patch)\b", q_lower):
            clauses.append(FilterClause(field="priority_tier", operator="CONTAINS", value="P1"))
            explanation_parts.append("Priority is P1 (High Priority)")
        elif re.search(r"\b(p2|sprint fix)\b", q_lower):
            clauses.append(FilterClause(field="priority_tier", operator="CONTAINS", value="P2"))
            explanation_parts.append("Priority is P2 (Scheduled Fix)")
        elif re.search(r"\b(p3|backlog)\b", q_lower):
            clauses.append(FilterClause(field="priority_tier", operator="CONTAINS", value="P3"))
            explanation_parts.append("Priority is P3 (Backlog)")
        elif re.search(r"\bact\b", q_lower) and "cisa" not in q_lower:
            clauses.append(FilterClause(field="ssvc_decision", operator="EQ", value="ACT"))
            explanation_parts.append("SSVC decision is ACT")
        elif re.search(r"\battend\b", q_lower):
            clauses.append(FilterClause(field="ssvc_decision", operator="EQ", value="ATTEND"))
            explanation_parts.append("SSVC decision is ATTEND")
        elif re.search(r"\btrack\b", q_lower):
            clauses.append(FilterClause(field="ssvc_decision", operator="CONTAINS", value="TRACK"))
            explanation_parts.append("SSVC decision is TRACK")

        # 8. Category & Specific Vulnerability keywords (matches data/findings.json taxonomy)
        matched_categories = []
        if re.search(r"\b(broken\s+auth(?:entication)?|auth(?:entication)?\s+bypass|login\s+bypass)\b", q_lower):
            matched_categories.append("Broken Authentication")
        if re.search(r"\b(brute\s*force|rate\s*limit(?:ing)?|credential\s*stuffing)\b", q_lower):
            matched_categories.append("Brute Force")
        if re.search(r"\b(exposed\s*service[s]?|open\s*port[s]?|exposed\s*port[s]?|debug\s*endpoint)\b", q_lower):
            matched_categories.append("Exposed Services")
        if re.search(r"\b(ssl|tls|weak\s*cipher|expired\s*cert(?:ificate)?)\b", q_lower):
            matched_categories.append("SSL/TLS")
        if re.search(r"\b(misconfig(?:uration)?|security\s*misconfig|insecure\s*default)\b", q_lower):
            matched_categories.append("Security Misconfiguration")
        if re.search(r"\b(ssrf|request\s*forgery)\b", q_lower):
            matched_categories.append("SSRF")
        if re.search(r"\b(sql|sqli|sql\s*injection)\b", q_lower):
            matched_categories.append("SQL Injection")
        if re.search(r"\b(xss|cross\s*site\s*scripting)\b", q_lower):
            matched_categories.append("XSS")
        if re.search(r"\b(idor|bola|broken\s*object)\b", q_lower):
            matched_categories.append("IDOR/BOLA")
        if re.search(r"\b(secret|token|api\s*key|credential|private\s*key|aws\s*key)\b", q_lower):
            matched_categories.append("Secret Leak")
        if re.search(r"\b(path\s*traversal|directory\s*traversal|arbitrary\s*file)\b", q_lower):
            matched_categories.append("Path Traversal")
        if re.search(r"\b(deserialization|pickle|unsafe\s*object)\b", q_lower):
            matched_categories.append("Deserialization")
        if re.search(r"\b(supply\s*chain|vulnerable\s*package|outdated\s*package)\b", q_lower):
            matched_categories.append("CVE")

        if len(matched_categories) == 1:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value=matched_categories[0]))
            explanation_parts.append(f"Category is {matched_categories[0]}")
        elif len(matched_categories) > 1:
            clauses.append(FilterClause(field="category", operator="IN", value=matched_categories))
            explanation_parts.append(f"Category in [{', '.join(matched_categories)}]")

        if re.search(r"\b(command\s*injection|os\s*injection)\b", q_lower):
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Command"))
            explanation_parts.append("Vulnerability is Command Injection")
        elif re.search(r"\b(log4j|log4shell)\b", q_lower):
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Log4j"))
            explanation_parts.append("Title contains Log4j")
        elif re.search(r"\b(rce|remote\s*code\s*execution)\b", q_lower):
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Execution"))
            explanation_parts.append("Vulnerability grants Remote Code Execution")

        # 9. Asset domain keywords
        if re.search(r"\b(payment|payments|billing|checkout|stripe)\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="payment"))
            explanation_parts.append("Asset name matches payment / billing service")
        elif re.search(r"\bauth\b", q_lower) and not any(c.field == "category" for c in clauses):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="auth"))
            explanation_parts.append("Asset name matches auth service")
        elif re.search(r"\bportal\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="portal"))
            explanation_parts.append("Asset name matches customer/legacy portal")
        elif re.search(r"\b(storage|s3|bucket|gcs)\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="storage"))
            explanation_parts.append("Asset references Cloud Storage")
        elif re.search(r"\b(k8s|kubernetes|kubelet)\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="k8s"))
            explanation_parts.append("Asset references Kubernetes infrastructure")
        elif re.search(r"\b(cache|redis)\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="cache"))
            explanation_parts.append("Asset references cache / Redis")
        elif re.search(r"\b(db|database|postgres|mysql)\b", q_lower):
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="db"))
            explanation_parts.append("Asset references database tier")

        # 10. Status extraction
        if "open" in q_lower and not re.search(r"\bopen\s*port\b", q_lower):
            clauses.append(FilterClause(field="status", operator="EQ", value="OPEN"))
            explanation_parts.append("Status is OPEN")
        elif "resolved" in q_lower or "closed" in q_lower:
            clauses.append(FilterClause(field="status", operator="EQ", value="RESOLVED"))
            explanation_parts.append("Status is RESOLVED")

        # 11. Limit & Sort extraction
        limit = None
        limit_match = re.search(r"\b(?:top|first|limit)\s*([0-9]+)\b", q_lower)
        if limit_match:
            limit = int(limit_match.group(1))

        sort_by = None
        sort_order: Literal["ASC", "DESC"] = "DESC"
        if re.search(r"\b(?:sort\s+by|highest|by|rank\s+by)\s+cvss\b", q_lower):
            sort_by = "cvss_score"
            sort_order = "DESC"
        elif re.search(r"\b(?:sort\s+by|highest|by|rank\s+by)\s+risk\b", q_lower) or "most critical" in q_lower:
            sort_by = "composite_risk_score"
            sort_order = "DESC"
        elif re.search(r"\b(?:sort\s+by|highest|by|rank\s+by)\s+epss\b", q_lower):
            sort_by = "epss_score"
            sort_order = "DESC"

        # 12. Logical operator across distinct clauses
        # Strip intra-clause "or" phrases like "critical or high" so they do not make the overall query an OR
        q_no_intra_or = re.sub(r"\b(critical\s+(?:or|and)\s+high|high\s+(?:or|and)\s+critical)\b", "", q_lower)
        has_or = " or " in q_no_intra_or
        has_and = " and " in q_no_intra_or or "with" in q_no_intra_or
        distinct_fields = set(c.field for c in clauses)

        # If query mixes required conditions with grouped OR alternatives across different fields:
        if has_or and len(distinct_fields) >= 3:
            return StructuredFilterQuery(
                raw_query=q,
                logical_operator="AND",
                clauses=[],
                explanation="Unsupported query: Nested Boolean groupings (combining required AND criteria with OR alternatives across multiple fields) cannot be represented in a flat filter AST.",
                sort_by=sort_by,
                sort_order=sort_order,
                limit=0
            )

        logical_op: Literal["AND", "OR"] = "OR" if has_or and not has_and else "AND"

        if not explanation_parts:
            # Check if this is an explicit unfiltered listing/ranking query (e.g. "top 5 findings by risk", "show all findings")
            clean_q = re.sub(r"^(?:show|find|list|search|get|display|view)\s+(?:me\s+)?", "", q, flags=re.IGNORECASE).strip()
            is_explicit_all = bool(re.search(r"^(?:all\s+findings|all\s+vulnerabilities|all\s+issues|all|inventory|findings|vulnerabilities)$", clean_q.lower()))
            if is_explicit_all or ((limit or sort_by) and not clean_q):
                explanation = "All findings"
                if sort_by:
                    explanation += f" sorted by {sort_by} ({sort_order})"
                if limit:
                    explanation += f" (top {limit} results)"
            else:
                # Remove common inventory nouns to extract actual search keyword
                search_term = re.sub(r"\b(findings|vulnerabilities|issues)\b", "", clean_q, flags=re.IGNORECASE).strip()
                search_term = search_term or clean_q or q
                explanation = f"Keyword search for: '{search_term}'"
                clauses.append(FilterClause(field="title", operator="CONTAINS", value=search_term))
        else:
            sep = " OR " if logical_op == "OR" else " AND "
            explanation = "Filter criteria: " + sep.join(explanation_parts)
            if sort_by:
                explanation += f" sorted by {sort_by} ({sort_order})"
            if limit:
                explanation += f" (limited to top {limit} results)"

        return StructuredFilterQuery(
            raw_query=q,
            logical_operator=logical_op,
            clauses=clauses,
            explanation=explanation,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=limit
        )
