"""
Milestone 4: Next-Check Advisory Scanner Suggester Module.
"""

from ai_advisory.next_check.models import (
    NextCheckType,
    SafetyRating,
    NextCheckSuggestion,
    FindingNextCheckPlan,
    BatchNextCheckReport
)
from ai_advisory.next_check.rule_engine import (
    NextCheckRule,
    NextCheckRuleEngine,
    STANDARD_NEXT_CHECK_RULES
)
from ai_advisory.next_check.advisor import NextCheckAdvisor
from ai_advisory.next_check.pipeline import NextCheckPipeline
from ai_advisory.next_check.suggester import (
    MITRE_NEXT_CHECK_CATALOG,
    SSH_NEXT_CHECKS,
    NextCheckSuggester,
    SuggestedCheck,
    suggest_next_checks,
)

__all__ = [
    "NextCheckType",
    "SafetyRating",
    "NextCheckSuggestion",
    "FindingNextCheckPlan",
    "BatchNextCheckReport",
    "NextCheckRule",
    "NextCheckRuleEngine",
    "STANDARD_NEXT_CHECK_RULES",
    "NextCheckAdvisor",
    "NextCheckPipeline",
    "SuggestedCheck",
    "NextCheckSuggester",
    "MITRE_NEXT_CHECK_CATALOG",
    "SSH_NEXT_CHECKS",
    "suggest_next_checks",
]

