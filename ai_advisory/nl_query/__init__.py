"""
Natural Language Query Engine over Findings (NL-to-Filter) Module (Milestone 3)
Compiles conversational security queries into strongly typed Filter ASTs
and deterministically queries findings with zero hallucinations.
"""

from .compiler import NLQueryCompiler
from .executor import DeterministicQueryExecutor
from .pipeline import NLQueryPipeline

__all__ = [
    "NLQueryCompiler",
    "DeterministicQueryExecutor",
    "NLQueryPipeline",
]

