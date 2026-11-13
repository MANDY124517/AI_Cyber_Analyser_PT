from __future__ import annotations
import re
from typing import Dict, Any, Union, Optional


def _extract_field(finding: Union[Dict[str, Any], Any], field_name: str, default: Any = None) -> Any:
    """Helper to extract a field whether finding is a dict or a Pydantic model."""
    if isinstance(finding, dict):
        return finding.get(field_name, default)
    return getattr(finding, field_name, default)


def _normalize_package_name(component_str: Optional[str]) -> Optional[str]:
    """Extract clean base package name without version tags, preserving file paths."""
    if not component_str:
        return None
    cleaned = component_str.lower().strip()
    # Distinguish file paths from package coordinates
    is_path = bool(
        ("/" in cleaned or "\\" in cleaned)
        and not cleaned.startswith("@")
        and (re.search(r"\.[a-zA-Z0-9_-]+$", cleaned) or cleaned.startswith(("./", "../", "/")))
    )
    if is_path:
        return cleaned.replace("\\", "/")

    # Scoped package coordinate e.g. @org/pkg@1.2.3 -> @org/pkg
    if cleaned.startswith("@") and "/" in cleaned:
        parts = cleaned[1:].split("@", 1)
        return "@" + parts[0]

    # For valid package coordinates, remove version delimiters like :2.14, @1.2.3, ==3.4.1
    base = re.split(r"[:@=<>~]", cleaned)[0].strip()
    return base if len(base) > 1 else cleaned


def compute_cve_similarity(f1: Any, f2: Any) -> float:
    """Compute CVE match score."""
    cve1 = _extract_field(f1, "cve_id")
    cve2 = _extract_field(f2, "cve_id")
    if cve1 and cve2 and isinstance(cve1, str) and isinstance(cve2, str):
        cve1_clean = cve1.strip().upper()
        cve2_clean = cve2.strip().upper()
        if cve1_clean and cve2_clean and cve1_clean.startswith("CVE-") and cve2_clean.startswith("CVE-"):
            return 1.0 if cve1_clean == cve2_clean else 0.0
    return 0.0


def compute_component_similarity(f1: Any, f2: Any) -> float:
    """Compute component and package similarity score."""
    comp1 = _extract_field(f1, "component")
    comp2 = _extract_field(f2, "component")

    if not comp1 or not comp2 or not isinstance(comp1, str) or not isinstance(comp2, str):
        return 0.0

    base1 = _normalize_package_name(comp1)
    base2 = _normalize_package_name(comp2)

    if base1 and base2 and base1 == base2:
        return 0.95

    # Token-level Jaccard similarity for path or file components
    tokens1 = set(re.findall(r"\w+", comp1.lower()))
    tokens2 = set(re.findall(r"\w+", comp2.lower()))
    if not tokens1 or not tokens2:
        return 0.0

    intersection = len(tokens1 & tokens2)
    union = len(tokens1 | tokens2)
    return round(intersection / union, 3) if union > 0 else 0.0


def compute_category_similarity(f1: Any, f2: Any) -> float:
    """Compute vulnerability category / CWE similarity."""
    raw1 = _extract_field(f1, "category")
    raw2 = _extract_field(f2, "category")
    if raw1 is None or raw2 is None:
        return 0.0

    cat1 = str(raw1).lower().strip()
    cat2 = str(raw2).lower().strip()

    if not cat1 or not cat2 or cat1 == "none" or cat2 == "none":
        return 0.0

    if cat1 == cat2:
        return 1.0

    # Semantic taxonomy groupings
    groups = [
        {"sql injection", "sqli", "blind sqli", "cwe-89"},
        {"xss", "cross-site scripting", "stored xss", "reflected xss", "dom xss", "cwe-79"},
        {"idor", "bola", "broken access control", "broken object level authorization", "cwe-284", "cwe-639"},
        {"ssl", "tls", "cryptographic & ssl/tls issues", "weak cipher", "cwe-326", "cwe-327"},
        {"secret leak", "credential leak", "hardcoded credentials", "cwe-798"},
        {"exposed service", "unauthenticated service", "misconfiguration", "exposed redis", "cwe-16"},
        {"ssrf", "server-side request forgery", "cwe-918"},
        {"path traversal", "lfi", "local file inclusion", "cwe-22"},
    ]

    for g in groups:
        if any(term in cat1 for term in g) and any(term in cat2 for term in g):
            return 0.85

    return 0.0


def compute_asset_similarity(f1: Any, f2: Any) -> float:
    """Compute infrastructure proximity / asset similarity score."""
    raw1 = _extract_field(f1, "asset")
    raw2 = _extract_field(f2, "asset")
    if raw1 is None or raw2 is None:
        return 0.0

    asset1 = str(raw1).lower().strip()
    asset2 = str(raw2).lower().strip()

    if not asset1 or not asset2 or asset1 == "none" or asset2 == "none":
        return 0.0

    if asset1 == asset2:
        return 1.0

    # Domain / Subnet pattern matching
    parts1 = asset1.split(".")
    parts2 = asset2.split(".")
    if len(parts1) >= 2 and len(parts2) >= 2:
        # Same top 2 domain segments (e.g., corp.internal, store.internal)
        if parts1[-2:] == parts2[-2:]:
            return 0.60

    return 0.0


def compute_pairwise_similarity(f1: Any, f2: Any) -> float:
    """
    Compute deterministic composite similarity score S(f1, f2) in [0.0, 1.0].
    Strict Rule: Identical non-null CVE IDs are unconditionally connected (similarity >= 0.90).
    """
    cve_sim = compute_cve_similarity(f1, f2)
    comp_sim = compute_component_similarity(f1, f2)
    cat_sim = compute_category_similarity(f1, f2)
    asset_sim = compute_asset_similarity(f1, f2)

    # 1. Unconditional CVE rule: If same valid CVE, they share the identical vulnerability defect!
    if cve_sim == 1.0:
        return max(0.90, round(0.40 * cve_sim + 0.30 * max(comp_sim, 0.80) + 0.15 * cat_sim + 0.15 * asset_sim, 3))

    # 2. Same component / package rule (e.g. multiple distinct CVEs or bugs on the same package)
    if comp_sim >= 0.90:
        return round(0.50 * comp_sim + 0.30 * cat_sim + 0.20 * asset_sim, 3)

    # 3. Same asset with same category / flaw
    if asset_sim == 1.0 and cat_sim >= 0.85:
        return round(0.50 * cat_sim + 0.30 * asset_sim + 0.20 * comp_sim, 3)

    # 4. Standard weighted formula
    score = (0.35 * comp_sim) + (0.35 * cat_sim) + (0.30 * asset_sim)
    return round(score, 3)

