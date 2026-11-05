from __future__ import annotations
import logging
from typing import List, Dict, Any, Optional

from ..models import (
    StructuredFilterQuery,
    NLQueryResult,
)
from .compiler import NLQueryCompiler
from .executor import DeterministicQueryExecutor

logger = logging.getLogger("ai_advisory.nl_query.pipeline")


class NLQueryPipeline:
    """
    End-to-end Natural Language Query Pipeline.
    Compiles natural language questions into structured filter ASTs and deterministically
    evaluates them against the finding inventory.
    """

    def __init__(self, compiler: Optional[NLQueryCompiler] = None):
        self.compiler = compiler or NLQueryCompiler()
        self.executor = DeterministicQueryExecutor()

    async def run(
        self,
        query: str,
        findings: List[Dict[str, Any]]
    ) -> NLQueryResult:
        """Asynchronously compile and execute natural language query."""
        compiled_filter = await self.compiler.compile(query)
        result = self.executor.execute(compiled_filter, findings)
        return result

    def run_sync(
        self,
        query: str,
        findings: List[Dict[str, Any]]
    ) -> NLQueryResult:
        """Synchronously compile and execute natural language query (offline / CLI)."""
        compiled_filter = self.compiler.compile_sync(query)
        result = self.executor.execute(compiled_filter, findings)
        return result

    def execute_structured(
        self,
        query: StructuredFilterQuery,
        findings: List[Dict[str, Any]]
    ) -> NLQueryResult:
        """Execute pre-compiled StructuredFilterQuery directly against inventory."""
        return self.executor.execute(query, findings)

