"""
Analyst edit distance and token similarity metrics.
Quantifies human modification rates over AI-generated remediation proposals.
Zero third-party library dependencies (pure Python).
"""

from __future__ import annotations
import re
from typing import Tuple, Optional, Set


def compute_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Compute classical Levenshtein edit distance between two strings using O(min(N, M)) memory.
    """
    if s1 == s2:
        return 0
    if not s1:
        return len(s2)
    if not s2:
        return len(s1)

    # Ensure s1 is the shorter string to optimize space
    if len(s1) > len(s2):
        s1, s2 = s2, s1

    prev_row = list(range(len(s1) + 1))
    for j, c2 in enumerate(s2):
        curr_row = [j + 1] * (len(s1) + 1)
        for i, c1 in enumerate(s1):
            insertions = prev_row[i + 1] + 1
            deletions = curr_row[i] + 1
            substitutions = prev_row[i] + (0 if c1 == c2 else 1)
            curr_row[i + 1] = min(insertions, deletions, substitutions)
        prev_row = curr_row

    return prev_row[-1]


def compute_normalized_levenshtein_ratio(s1: str, s2: str) -> float:
    """
    Normalized character-level similarity ratio between 0.0 and 1.0.
    1.0 = identical strings
    0.0 = completely disjoint strings
    """
    if s1 == s2:
        return 1.0
    s1_clean = s1.strip()
    s2_clean = s2.strip()
    if not s1_clean and not s2_clean:
        return 1.0
    max_len = max(len(s1_clean), len(s2_clean))
    if max_len == 0:
        return 1.0

    dist = compute_levenshtein_distance(s1_clean, s2_clean)
    ratio = 1.0 - (dist / max_len)
    return max(0.0, min(1.0, round(ratio, 4)))


def _tokenize(text: str) -> Set[str]:
    """Extract normalized alphanumeric word and code tokens."""
    raw_tokens = re.findall(r"[A-Za-z0-9_.-]+", text.lower())
    clean_tokens = {t.strip(".,;:!?`'\"()[]{}") for t in raw_tokens}
    return {t for t in clean_tokens if t}


def compute_token_jaccard_similarity(s1: str, s2: str) -> float:
    """
    Token-level Jaccard similarity coefficient |A ∩ B| / |A ∪ B|.
    Measures preservation of technical names, package coordinates, and code symbols.
    """
    t1 = _tokenize(s1)
    t2 = _tokenize(s2)
    if not t1 and not t2:
        return 1.0
    union = t1 | t2
    if not union:
        return 1.0
    intersection = t1 & t2
    return round(len(intersection) / len(union), 4)


def analyze_remediation_edits(
    original: str,
    edited: Optional[str]
) -> Tuple[float, float]:
    """
    Returns (levenshtein_ratio, token_jaccard_ratio).
    If edited is None or identical, returns (1.0, 1.0) indicating 0% modification.
    """
    if edited is None or edited.strip() == original.strip():
        return 1.0, 1.0

    lev_ratio = compute_normalized_levenshtein_ratio(original, edited)
    token_ratio = compute_token_jaccard_similarity(original, edited)
    return lev_ratio, token_ratio
