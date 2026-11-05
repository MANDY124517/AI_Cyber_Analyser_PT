from __future__ import annotations
import os
import re
import json
import logging
from typing import Dict, Any, List, Optional
import httpx

from ..models import (
    FilterOperator,
    FilterField,
    FilterClause,
    StructuredFilterQuery,
)
from .prompts import SYSTEM_NL_QUERY_PROMPT, build_nl_query_prompt

logger = logging.getLogger("ai_advisory.nl_query.compiler")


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

    def _detect_provider(self) -> str:
        provider_env = os.getenv("LLM_PROVIDER", "").lower().strip()
        if provider_env in ["ollama", "gemini", "openai", "anthropic"]:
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

        elif self.provider == "ollama":
            try:
                return await self._compile_with_ollama(user_query)
            except Exception as e:
                logger.warning(f"Ollama query compilation failed: {e}. Falling back to heuristic.")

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
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(text)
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
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return self._validate_and_normalize(parsed, user_query)

    async def _compile_with_ollama(self, user_query: str) -> StructuredFilterQuery:
        prompt = build_nl_query_prompt(user_query)
        model = os.getenv("OLLAMA_MODEL", "llama3.2:latest")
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
        timeout_cfg = httpx.Timeout(20.0, connect=2.0)
        async with httpx.AsyncClient(timeout=timeout_cfg) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            content = data.get("message", {}).get("content", "{}")
            cleaned = re.sub(r"^```json\s*", "", content.strip())
            cleaned = re.sub(r"```$", "", cleaned.strip())
            parsed = json.loads(cleaned)
            return self._validate_and_normalize(parsed, user_query)

    def _validate_and_normalize(self, parsed: Dict[str, Any], raw_query: str) -> StructuredFilterQuery:
        """Validate and normalize LLM JSON into StructuredFilterQuery."""
        if not parsed.get("raw_query"):
            parsed["raw_query"] = raw_query
        if not parsed.get("explanation"):
            parsed["explanation"] = f"Filter compiled from query: {raw_query}"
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

        # 1. Severity extraction
        if re.search(r"\b(critical\s+(?:and|or)\s+high|high\s+(?:and|or)\s+critical)\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="IN", value=["CRITICAL", "HIGH"]))
            explanation_parts.append("Severity is CRITICAL or HIGH")
        elif re.search(r"\bcritical\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="CRITICAL"))
            explanation_parts.append("Severity is CRITICAL")
        elif re.search(r"\bhigh\b", q_lower) and not re.search(r"\bhigh\s+risk\b", q_lower) and not re.search(r"\bhigh\s+epss\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="HIGH"))
            explanation_parts.append("Severity is HIGH")
        elif re.search(r"\bmedium\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="MEDIUM"))
            explanation_parts.append("Severity is MEDIUM")
        elif re.search(r"\blow\b", q_lower):
            clauses.append(FilterClause(field="severity", operator="EQ", value="LOW"))
            explanation_parts.append("Severity is LOW")

        # 2. EPSS extraction
        epss_match = re.search(r"epss\s*(?:score)?\s*(>|>=|<|<=|greater than|above|over|higher than)\s*([0-9]+(?:\.[0-9]+)?|\.[0-9]+)%?", q_lower)
        if epss_match:
            op_sym, val_str = epss_match.groups()
            val = float(val_str)
            if "%" in epss_match.group(0) or val > 1.0:
                val = val / 100.0
            operator: FilterOperator = "GTE" if op_sym in [">=", "above", "over", "higher than"] else "GT"
            if op_sym in ["<", "<="]:
                operator = "LTE" if op_sym == "<=" else "LT"
            clauses.append(FilterClause(field="epss_score", operator=operator, value=round(val, 4)))
            explanation_parts.append(f"EPSS score {op_sym} {val:.2f}")
        elif "high epss" in q_lower:
            clauses.append(FilterClause(field="epss_score", operator="GTE", value=0.30))
            explanation_parts.append("EPSS score >= 0.30 (High probability of exploitation)")

        # 3. CISA KEV / Weaponization extraction
        if any(term in q_lower for term in ["cisa kev", "cisa-kev", "kev", "weaponized", "in the wild", "actively exploited"]):
            clauses.append(FilterClause(field="cisa_kev_listed", operator="EQ", value=True))
            explanation_parts.append("Listed in CISA Known Exploited Vulnerabilities (KEV) catalog")

        # 4. CVSS Score extraction
        cvss_match = re.search(r"cvss\s*(?:score)?\s*(>|>=|<|<=|greater than|above|over)\s*([0-9]+(?:\.[0-9]+)?)", q_lower)
        if cvss_match:
            op_sym, val_str = cvss_match.groups()
            val = float(val_str)
            operator: FilterOperator = "GTE" if ">=" in op_sym or "above" in op_sym else "GT"
            if "<" in op_sym:
                operator = "LTE" if "<=" in op_sym else "LT"
            clauses.append(FilterClause(field="cvss_score", operator=operator, value=val))
            explanation_parts.append(f"CVSS score {op_sym} {val}")

        # 5. Composite Risk Score extraction
        risk_match = re.search(r"(?:composite\s+)?risk\s*(?:score)?\s*(>|>=|<|<=|above|over|greater than)\s*([0-9]+(?:\.[0-9]+)?)", q_lower)
        if risk_match:
            op_sym, val_str = risk_match.groups()
            val = float(val_str)
            operator: FilterOperator = "GTE" if ">=" in op_sym or "above" in op_sym else "GT"
            if "<" in op_sym:
                operator = "LTE" if "<=" in op_sym else "LT"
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
        elif re.search(r"\bact\b", q_lower) and "cisa" not in q_lower:
            clauses.append(FilterClause(field="ssvc_decision", operator="EQ", value="ACT"))
            explanation_parts.append("SSVC decision is ACT")

        # 8. Category & Specific Vulnerability keywords
        if "log4j" in q_lower or "log4shell" in q_lower:
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Log4j"))
            explanation_parts.append("Title contains Log4j")
        elif "rce" in q_lower or "remote code execution" in q_lower:
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Execution"))
            explanation_parts.append("Vulnerability grants Remote Code Execution")
        elif "ssrf" in q_lower or "request forgery" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="SSRF"))
            explanation_parts.append("Category is SSRF")
        elif "sql" in q_lower or "sqli" in q_lower or "injection" in q_lower and "command" not in q_lower and "jndi" not in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="SQL Injection"))
            explanation_parts.append("Category is SQL Injection")
        elif "xss" in q_lower or "cross-site scripting" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="XSS"))
            explanation_parts.append("Category is XSS")
        elif "idor" in q_lower or "bola" in q_lower or "authorization" in q_lower and "broken" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="IDOR/BOLA"))
            explanation_parts.append("Category is IDOR/BOLA")
        elif "secret" in q_lower or "token" in q_lower or "api key" in q_lower or "stripe" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="Secret Leak"))
            explanation_parts.append("Category is Secret Leak")
        elif "traversal" in q_lower or "arbitrary file" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="Path Traversal"))
            explanation_parts.append("Category is Path Traversal")
        elif "deserialization" in q_lower or "pickle" in q_lower:
            clauses.append(FilterClause(field="category", operator="CONTAINS", value="Deserialization"))
            explanation_parts.append("Category is Insecure Deserialization")
        elif "redis" in q_lower:
            clauses.append(FilterClause(field="title", operator="CONTAINS", value="Redis"))
            explanation_parts.append("Title references Redis cache")
        elif "kubelet" in q_lower or "k8s" in q_lower or "kubernetes" in q_lower:
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="k8s"))
            explanation_parts.append("Asset references Kubernetes infrastructure")
        elif "storage" in q_lower or "s3" in q_lower or "bucket" in q_lower:
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="storage"))
            explanation_parts.append("Asset references Cloud Storage")

        # 9. Asset domain keywords
        if "auth" in q_lower and "broken" not in q_lower:
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="auth"))
            explanation_parts.append("Asset name matches auth service")
        elif "billing" in q_lower:
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="billing"))
            explanation_parts.append("Asset name matches billing domain")
        elif "portal" in q_lower and "portal" not in [c.value for c in clauses if c.field == "asset"]:
            clauses.append(FilterClause(field="asset", operator="CONTAINS", value="portal"))
            explanation_parts.append("Asset name matches customer/legacy portal")

        # 10. Status extraction
        if "open" in q_lower and "open port" not in q_lower:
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

        # Logical operator
        logical_op: Literal["AND", "OR"] = "OR" if " or " in q_lower and " and " not in q_lower else "AND"

        if not explanation_parts:
            # Check if this is an unfiltered listing/ranking query (e.g. "top 5 findings by risk", "show all findings")
            if limit or sort_by or re.search(r"\b(all|findings|vulnerabilities|issues)\b", q_lower):
                explanation = "All findings"
                if sort_by:
                    explanation += f" sorted by {sort_by} ({sort_order})"
                if limit:
                    explanation += f" (top {limit} results)"
            else:
                clean_q = re.sub(r"^(?:show|find|list|search|get)\s+(?:me\s+)?(?:all\s+)?", "", q, flags=re.IGNORECASE).strip()
                explanation = f"Keyword search for: '{clean_q or q}'"
                clauses.append(FilterClause(field="title", operator="CONTAINS", value=clean_q or q))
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
