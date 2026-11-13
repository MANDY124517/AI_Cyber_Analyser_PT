from __future__ import annotations
from typing import List, Dict, Any, Optional, Tuple, Set
from datetime import datetime, timezone

from ..models import (
    AttackStage,
    AttackHop,
    AttackPath,
    AttackPathReport,
    AdvisoryFindingReport,
)
from .mitre_mapper import MITREMapper


class AttackChainBuilder:
    """
    Deterministic graph builder and attack-path discovery engine.
    Constructs multi-hop adversary attack graphs linking isolated vulnerabilities,
    evaluates lateral movement transitions, and computes deterministic choke points.
    """

    ZONE_INGRESS = "ZONE_0_INGRESS"
    ZONE_INTERNAL = "ZONE_1_INTERNAL"
    ZONE_CROWN_JEWEL = "ZONE_2_CROWN_JEWEL"

    def __init__(self, findings: List[Dict[str, Any]], evaluated_reports: Optional[List[AdvisoryFindingReport]] = None):
        self.findings = findings
        self.evaluated_map: Dict[str, AdvisoryFindingReport] = {}
        if evaluated_reports:
            for r in evaluated_reports:
                self.evaluated_map[r.finding_id] = r
        self.findings_map: Dict[str, Dict[str, Any]] = {
            f.get("id") or f.get("finding_id", ""): f for f in findings
        }

    def _determine_zone(self, finding: Dict[str, Any]) -> str:
        """Classify asset and finding into a defense zone."""
        asset = str(finding.get("asset", "")).lower()
        title = str(finding.get("title", "")).lower()
        category = str(finding.get("category", "")).lower()
        metadata = finding.get("metadata", {})
        tags = [str(t).lower() for t in metadata.get("tags", [])]

        # Crown jewel detection: Sensitive storage, DB exports, billing records
        if (
            "storage.googleapis.com" in asset
            or "s3." in asset
            or "exports" in asset
            or "pii-leak" in tags
            or "database" in asset
            or "customer pii" in title
        ):
            return self.ZONE_CROWN_JEWEL

        # Ingress detection: Edge domains, public portals, external APIs
        if (
            "portal" in asset
            or "gateway" in asset
            or ".com" in asset
            or ".io" in asset
            or "api." in asset
            or "payments" in asset
            or "customer" in asset
            or finding.get("asset_context", {}).get("internet_facing", False)
        ):
            # If it's specifically an internal service, put in INTERNAL
            if ".internal" in asset or "cache-" in asset or "k8s-node" in asset:
                return self.ZONE_INTERNAL
            return self.ZONE_INGRESS

        # Default to internal
        return self.ZONE_INTERNAL

    def _create_hop(self, finding: Dict[str, Any], step_number: int, stage_override: Optional[AttackStage] = None) -> AttackHop:
        """Create an AttackHop from a finding with MITRE mapping."""
        fid = finding.get("id") or finding.get("finding_id", "")
        title = finding.get("title", "")
        category = finding.get("category", "")
        asset = finding.get("asset", "")
        cve_id = finding.get("cve_id")
        evidence = finding.get("evidence", {})

        mapping = MITREMapper.map_finding(
            category=category,
            title=title,
            evidence=evidence,
            cve_id=cve_id
        )

        stage = stage_override or mapping.get("stage", "INITIAL_ACCESS")

        return AttackHop(
            step_number=step_number,
            finding_id=fid,
            asset=asset,
            title=title,
            stage=stage,
            mitre_technique_id=mapping.get("technique_id", "T1190"),
            mitre_technique_name=mapping.get("technique_name", "Exploit Public-Facing Application"),
            prerequisites=mapping.get("prerequisites", "Network connectivity to target asset"),
            attacker_gain=mapping.get("attacker_gain", "Expanded attack surface foothold")
        )

    def _is_rce(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        cve = str(f.get("cve_id", "")).lower()
        tags = [str(t).lower() for t in f.get("metadata", {}).get("tags", [])]
        return "rce" in title or "rce" in cat or "rce" in tags or "log4j" in title or "log4shell" in title or "cve-2021-44228" in cve or "command injection" in title

    def _is_internal_pivot(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        asset = str(f.get("asset", "")).lower()
        comp = str(f.get("component", "")).lower()
        return "redis" in title or "redis" in asset or "redis" in comp or "cache" in asset or "memcached" in title

    def _is_crown_jewel(self, f: Dict[str, Any]) -> bool:
        return self._determine_zone(f) == self.ZONE_CROWN_JEWEL

    def _is_ssrf(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "ssrf" in cat or "ssrf" in title or "request forgery" in title

    def _is_idor_bola(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "idor" in cat or "bola" in cat or "idor" in title or "bola" in title or "broken object" in title

    def _is_deserialization(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "deserialization" in cat or "pickle" in title or "unsafe object" in title

    def _is_k8s_node(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        asset = str(f.get("asset", "")).lower()
        return "kubelet" in title or "kubelet" in asset or "k8s" in asset or "kubernetes" in title

    def _is_secret_leak(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "secret" in cat or "secret" in title or "credential" in title or "token" in title

    def _is_xss(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "xss" in cat or "xss" in title or "cross-site scripting" in title

    def _is_cors_gateway(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "cors" in cat or "cors" in title or "gateway" in title

    def _is_tls_mitm(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "ssl" in cat or "tls" in cat or "cipher" in title or "sniffing" in title

    def _is_auth_bypass(self, f: Dict[str, Any]) -> bool:
        title = str(f.get("title", "")).lower()
        cat = str(f.get("category", "")).lower()
        return "jwt" in title or "auth" in cat or "authentication" in title

    def _is_transition_valid(self, f1: Dict[str, Any], f2: Dict[str, Any]) -> bool:
        """
        Validate whether an adversary transition between f1 and f2 is supported
        by capability prerequisites and asset relationships.
        """
        asset1 = str(f1.get("asset", "")).lower()
        asset2 = str(f2.get("asset", "")).lower()

        # 1. Same asset transition: always valid foothold
        if asset1 and asset2 and asset1 == asset2:
            return True

        # 2. Capability check: f1 must grant capability to reach downstream asset
        has_pivot_capability = (
            self._is_rce(f1)
            or self._is_ssrf(f1)
            or self._is_secret_leak(f1)
            or self._is_deserialization(f1)
            or self._is_tls_mitm(f1)
            or self._is_xss(f1)
        )
        if not has_pivot_capability:
            return False

        # 3. Asset relationship check
        # A) Cloud storage / crown jewel accessible via compromised credentials or outbound egress
        if self._is_crown_jewel(f2):
            return True

        # B) Shared network domain / internal infrastructure
        parts1 = asset1.split(".")
        parts2 = asset2.split(".")
        if len(parts1) >= 2 and len(parts2) >= 2 and parts1[-2:] == parts2[-2:]:
            return True

        # C) Common enterprise internal subnets/suffixes
        is_internal1 = any(s in asset1 for s in [".internal", ".corp", ".local", "node", "service"])
        is_internal2 = any(s in asset2 for s in [".internal", ".corp", ".local", "node", "service", "cache", "api"])
        if is_internal1 and is_internal2:
            return True

        # D) Explicit evidence transition links
        ev1 = str(f1.get("evidence", {})).lower()
        if asset2 in ev1 or any(p in ev1 for p in parts2 if len(p) > 4):
            return True

        return False

    def _find_chain_candidates(self) -> List[List[str]]:
        """
        Identify deterministic multi-hop vulnerability chains based on
        attack capability transitions and dynamic graph traversal.
        """
        chains: List[List[str]] = []

        # Capability Pattern 1: RCE -> Internal Pivot/Cache -> Crown Jewel
        for rce_id, f_rce in self.findings_map.items():
            if self._is_rce(f_rce):
                for pivot_id, f_pivot in self.findings_map.items():
                    if pivot_id != rce_id and self._is_internal_pivot(f_pivot) and self._is_transition_valid(f_rce, f_pivot):
                        for cj_id, f_cj in self.findings_map.items():
                            if cj_id not in (rce_id, pivot_id) and self._is_crown_jewel(f_cj) and self._is_transition_valid(f_pivot, f_cj):
                                chains.append([rce_id, pivot_id, cj_id])
                # Direct RCE to Crown Jewel if no intermediate pivot
                for cj_id, f_cj in self.findings_map.items():
                    if cj_id != rce_id and self._is_crown_jewel(f_cj) and self._is_transition_valid(f_rce, f_cj):
                        if not any(c[0] == rce_id and c[-1] == cj_id for c in chains):
                            chains.append([rce_id, cj_id])

        # Capability Pattern 2: SSRF -> BOLA / IDOR
        for ssrf_id, f_ssrf in self.findings_map.items():
            if self._is_ssrf(f_ssrf):
                for idor_id, f_idor in self.findings_map.items():
                    if idor_id != ssrf_id and self._is_idor_bola(f_idor) and self._is_transition_valid(f_ssrf, f_idor):
                        chains.append([ssrf_id, idor_id])

        # Capability Pattern 3: Deserialization RCE -> Exposed Kubelet
        for des_id, f_des in self.findings_map.items():
            if self._is_deserialization(f_des):
                for k8s_id, f_k8s in self.findings_map.items():
                    if k8s_id != des_id and self._is_k8s_node(f_k8s) and self._is_transition_valid(f_des, f_k8s):
                        chains.append([des_id, k8s_id])

        # Capability Pattern 4: Secret Leak -> Cloud Storage Bucket
        for sec_id, f_sec in self.findings_map.items():
            if self._is_secret_leak(f_sec):
                for cj_id, f_cj in self.findings_map.items():
                    if cj_id != sec_id and self._is_crown_jewel(f_cj) and self._is_transition_valid(f_sec, f_cj):
                        chains.append([sec_id, cj_id])

        # Capability Pattern 5: Stored XSS -> Permissive CORS
        for xss_id, f_xss in self.findings_map.items():
            if self._is_xss(f_xss):
                for cors_id, f_cors in self.findings_map.items():
                    if cors_id != xss_id and self._is_cors_gateway(f_cors) and self._is_transition_valid(f_xss, f_cors):
                        chains.append([xss_id, cors_id])

        # Capability Pattern 6: Insecure TLS -> JWT Auth Bypass -> BOLA
        for tls_id, f_tls in self.findings_map.items():
            if self._is_tls_mitm(f_tls):
                for auth_id, f_auth in self.findings_map.items():
                    if auth_id != tls_id and self._is_auth_bypass(f_auth) and self._is_transition_valid(f_tls, f_auth):
                        for idor_id, f_idor in self.findings_map.items():
                            if idor_id not in (tls_id, auth_id) and self._is_idor_bola(f_idor) and self._is_transition_valid(f_auth, f_idor):
                                chains.append([tls_id, auth_id, idor_id])

        # Merge discovered dynamic paths with capability chains while deduplicating
        dynamic_paths = self._dynamic_graph_traversal()

        seen_chains = set()
        merged_chains: List[List[str]] = []
        for ch in chains + dynamic_paths:
            ch_key = tuple(ch)
            if ch_key not in seen_chains and len(ch) >= 2:
                seen_chains.add(ch_key)
                merged_chains.append(ch)

        return merged_chains

    def _dynamic_graph_traversal(self) -> List[List[str]]:
        """
        Dynamic graph traversal for arbitrary finding sets:
        Links findings from Ingress (Zone 0) to Internal (Zone 1) to Crown Jewel (Zone 2)
        strictly when asset relationships and capability prerequisites validate each link.
        """
        ingress_nodes = []
        internal_nodes = []
        crown_jewels = []

        for fid, f in self.findings_map.items():
            zone = self._determine_zone(f)
            if zone == self.ZONE_CROWN_JEWEL:
                crown_jewels.append(fid)
            elif zone == self.ZONE_INTERNAL:
                internal_nodes.append(fid)
            else:
                ingress_nodes.append(fid)

        dynamic_chains = []
        for ing in ingress_nodes:
            f_ing = self.findings_map[ing]
            for cj in crown_jewels:
                if len(dynamic_chains) >= 5:
                    break
                if ing != cj:
                    f_cj = self.findings_map[cj]
                    if internal_nodes:
                        for inter in internal_nodes:
                            if inter != ing and inter != cj:
                                f_inter = self.findings_map[inter]
                                if self._is_transition_valid(f_ing, f_inter) and self._is_transition_valid(f_inter, f_cj):
                                    dynamic_chains.append([ing, inter, cj])
                                    break
                    else:
                        if self._is_transition_valid(f_ing, f_cj):
                            dynamic_chains.append([ing, cj])
            if len(dynamic_chains) >= 5:
                break

        return dynamic_chains

    def _calculate_choke_point(self, chain: List[str]) -> Tuple[str, str, str]:
        """
        Deterministically calculate the single highest-leverage choke point in the chain.
        Returns: (choke_point_finding_id, choke_point_asset, choke_point_rationale)
        """
        scores: Dict[str, float] = {}
        for idx, fid in enumerate(chain):
            finding = self.findings_map.get(fid, {})
            cvss = float(finding.get("cvss_score") or 7.0)
            cat = str(finding.get("category", "")).upper()
            title = str(finding.get("title", "")).upper()

            # Base score from CVSS
            score = cvss

            # Multiplier for entry point: severing at ingress blocks the entire downstream path
            position_weight = 1.3 if idx == 0 else (1.1 if idx == 1 else 0.8)

            # High-impact vulnerability type bonus (RCE, SSRF, Deserialization, Secret Leak)
            if "RCE" in cat or "RCE" in title or "DESERIALIZATION" in cat or "LOG4J" in title:
                score += 4.0
            elif "SSRF" in cat or "SSRF" in title:
                score += 3.0
            elif "SECRET" in cat or "CREDENTIAL" in title:
                score += 3.5

            # Evaluate intelligence if available
            eval_report = self.evaluated_map.get(fid)
            if eval_report:
                if eval_report.threat_intel.cisa_kev_listed:
                    score += 5.0
                if (eval_report.threat_intel.epss_score or 0) > 0.5:
                    score += 3.0

            scores[fid] = score * position_weight

        # Pick finding with the highest score
        best_fid = max(scores.keys(), key=lambda k: scores[k])
        best_finding = self.findings_map.get(best_fid, {})
        asset = best_finding.get("asset", "Internal Infrastructure")
        best_idx = chain.index(best_fid)

        if best_idx == 0:
            rationale = (
                f"Remediating {best_fid} ({best_finding.get('title')}) on {asset} permanently eliminates "
                f"adversary ingress and prevents the execution and lateral movement phases before an internal foothold is gained."
            )
        elif best_idx == len(chain) - 1:
            rationale = (
                f"Hardening {best_fid} ({best_finding.get('title')}) on {asset} closes the high-impact crown-jewel target, "
                f"preventing unauthorized data exfiltration even if preceding perimeter perimeters are breached."
            )
        else:
            rationale = (
                f"Securing {best_fid} ({best_finding.get('title')}) on {asset} severs the critical lateral movement pivot, "
                f"isolating the initial breach from reaching sensitive downstream infrastructure."
            )

        return best_fid, asset, rationale

    def _calculate_composite_risk(self, chain: List[str]) -> float:
        """
        Compute deterministic composite risk score of the attack path.
        """
        scores = []
        for fid in chain:
            eval_rep = self.evaluated_map.get(fid)
            if eval_rep:
                scores.append(eval_rep.prioritization.composite_risk_score)
            else:
                finding = self.findings_map.get(fid, {})
                cvss = float(finding.get("cvss_score") or 7.0)
                scores.append(cvss * 10.0)

        if not scores:
            return 50.0

        # Max individual finding risk + multi-hop progression boost
        base_risk = max(scores)
        hop_boost = min(15.0, (len(chain) - 1) * 5.0)

        # Has crown jewel check
        has_crown = any(self._determine_zone(self.findings_map.get(f, {})) == self.ZONE_CROWN_JEWEL for f in chain)
        crown_boost = 10.0 if has_crown else 0.0

        total = base_risk * 0.8 + (sum(scores) / len(scores)) * 0.2 + hop_boost + crown_boost
        return round(min(100.0, max(15.0, total)), 1)

    def _generate_path_title(self, chain: List[str]) -> Tuple[str, str]:
        """Generate human-readable title and crown jewel name for an attack path."""
        first_f = self.findings_map.get(chain[0], {})
        last_f = self.findings_map.get(chain[-1], {})

        first_title = first_f.get("title", "Perimeter Breach")
        last_asset = last_f.get("asset", "Internal Data Assets")

        if "Log4j" in first_title:
            return (
                "Log4j Remote Code Execution to Cloud Storage PII Exfiltration",
                last_asset
            )
        elif "SSRF" in first_title:
            return (
                "SSRF Internal Pivot to Multi-Tenant Billing Invoice Tampering",
                last_asset
            )
        elif "Pickle" in first_title or "Deserialization" in first_title:
            return (
                "Session Deserialization RCE to Kubernetes Cluster Compromise",
                last_asset
            )
        elif "Stripe" in first_title or "Secret" in first_title:
            return (
                "Exposed Production API Secrets to Cloud Data Leakage",
                last_asset
            )
        elif "TLS" in first_title or "Cipher" in first_title:
            return (
                "Transit Traffic Sniffing to Authentication Bypass and IDOR",
                last_asset
            )
        elif "XSS" in first_title:
            return (
                "Client-Side XSS Session Theft to Cross-Origin API Exploitation",
                last_asset
            )

        return (
            f"{first_f.get('title', 'Ingress Flaw')} to {last_asset} Breach",
            last_asset
        )

    def build_attack_paths(self) -> AttackPathReport:
        """
        Build and evaluate all attack paths across the loaded findings.
        Returns a complete AttackPathReport with deterministic choke points and hops.
        """
        candidate_chains = self._find_chain_candidates()
        paths: List[AttackPath] = []
        all_choke_points: Set[str] = set()

        for idx, chain in enumerate(candidate_chains, start=1):
            path_id = f"PATH-{idx:03d}"
            title, target_crown = self._generate_path_title(chain)
            choke_id, choke_asset, choke_rationale = self._calculate_choke_point(chain)
            composite_score = self._calculate_composite_risk(chain)
            all_choke_points.add(choke_id)

            # Build hops with kill-chain progression stages
            hops: List[AttackHop] = []
            for hop_idx, fid in enumerate(chain, start=1):
                finding = self.findings_map.get(fid, {})
                stage_override: Optional[AttackStage] = None

                # Determine contextual stage across the chain
                if hop_idx == 1:
                    stage_override = "INITIAL_ACCESS"
                elif hop_idx == len(chain):
                    stage_override = "EXFILTRATION" if "storage" in finding.get("asset", "").lower() or "exports" in finding.get("asset", "").lower() else "IMPACT"
                else:
                    if "cache" in finding.get("asset", "").lower() or "ssrf" in finding.get("title", "").lower() or "pivot" in finding.get("title", "").lower():
                        stage_override = "LATERAL_MOVEMENT"
                    elif "jwt" in finding.get("title", "").lower() or "auth" in finding.get("title", "").lower():
                        stage_override = "CREDENTIAL_ACCESS"
                    else:
                        stage_override = "EXECUTION"

                hop = self._create_hop(finding, step_number=hop_idx, stage_override=stage_override)
                hops.append(hop)

            path = AttackPath(
                path_id=path_id,
                title=title,
                target_crown_jewel=target_crown,
                initial_access_finding_id=chain[0],
                choke_point_finding_id=choke_id,
                choke_point_asset=choke_asset,
                choke_point_rationale=choke_rationale,
                composite_path_score=composite_score,
                hops=hops,
                narrative=None
            )
            paths.append(path)

        # Sort paths by descending composite risk
        paths.sort(key=lambda p: p.composite_path_score, reverse=True)

        critical_count = sum(1 for p in paths if p.composite_path_score >= 80.0)

        return AttackPathReport(
            report_title="Attack-Path Chaining & Lateral Movement Analysis Report",
            generated_at=datetime.now(timezone.utc).isoformat(),
            total_findings_evaluated=len(self.findings),
            total_paths_identified=len(paths),
            critical_paths_count=critical_count,
            key_choke_points=sorted(list(all_choke_points)),
            paths=paths
        )

