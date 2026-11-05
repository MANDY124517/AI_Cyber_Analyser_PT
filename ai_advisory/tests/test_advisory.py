import unittest
from pathlib import Path
from ai_advisory.models import (
    AssetContext,
    ThreatIntelData,
    PrioritizationResult,
    AdvisoryFindingReport,
)
from ai_advisory.threat_intel.epss_client import EPSSClient
from ai_advisory.threat_intel.cisa_kev_client import CISAKEVClient
from ai_advisory.threat_intel.intel_aggregator import ThreatIntelAggregator
from ai_advisory.prioritization.matrix import PrioritizationEngine
from ai_advisory.narrative.generator import NarrativeGenerator
from ai_advisory.pipeline import AIAdvisoryPipeline


class TestAIAdvisory(unittest.TestCase):

    def setUp(self):
        self.epss = EPSSClient()
        self.kev = CISAKEVClient()
        self.aggregator = ThreatIntelAggregator(epss_client=self.epss, kev_client=self.kev)
        self.prioritizer = PrioritizationEngine()
        self.pipeline = AIAdvisoryPipeline(
            intel_aggregator=self.aggregator,
            prioritization_engine=self.prioritizer,
            narrative_generator=NarrativeGenerator()
        )

    def test_epss_lookup_log4shell(self):
        """Verify EPSS probability lookup for Log4Shell returns > 90% probability."""
        res = self.epss.get_score("CVE-2021-44228")
        self.assertIsNotNone(res["epss"])
        self.assertGreater(res["epss"], 0.90)

    def test_cisa_kev_lookup(self):
        """Verify CISA KEV client detects confirmed weaponized CVEs."""
        res_log4j = self.kev.check_vulnerability("CVE-2021-44228")
        self.assertTrue(res_log4j["listed"])

        res_unknown = self.kev.check_vulnerability("CVE-1999-99999")
        self.assertFalse(res_unknown["listed"])

    def test_cvss_trap_logic(self):
        """
        Verify that a Medium CVSS (5.5) on CISA KEV is escalated over a
        High CVSS (9.0) with zero real-world exploitation.
        """
        asset_prod = AssetContext(
            asset_id="web.corp.com",
            environment="production",
            internet_facing=True,
            business_criticality="CRITICAL",
            data_classification="CONFIDENTIAL"
        )

        # Scenario 1: Medium CVSS 5.5, but in CISA KEV (Actively weaponized in the wild)
        intel_kev = ThreatIntelData(
            cve_id="CVE-2023-38606",
            epss_score=0.62,
            epss_percentile=0.96,
            cisa_kev_listed=True,
            known_ransomware_campaign=True
        )
        prio_kev = self.prioritizer.calculate_priority(
            cvss_score=5.5,
            severity="MEDIUM",
            threat_intel=intel_kev,
            asset_context=asset_prod
        )
        # Should be escalated to P0 or P1 due to active weaponization
        self.assertIn(prio_kev.priority_tier, ["P0 - Immediate Action Required", "P1 - High Priority Patch"])
        self.assertIn(prio_kev.ssvc_decision, ["ACT", "ATTEND"])

        # Scenario 2: High CVSS 9.2, but 0.01% EPSS and NOT in KEV on staging asset
        asset_staging = AssetContext(
            asset_id="staging-internal.corp.local",
            environment="staging",
            internet_facing=False,
            business_criticality="LOW",
            data_classification="INTERNAL"
        )
        intel_theoretical = ThreatIntelData(
            cve_id="CVE-2024-0000",
            epss_score=0.0008,
            epss_percentile=0.20,
            cisa_kev_listed=False
        )
        prio_theoretical = self.prioritizer.calculate_priority(
            cvss_score=9.2,
            severity="CRITICAL",
            threat_intel=intel_theoretical,
            asset_context=asset_staging
        )
        # Should be de-escalated to P2 or P3 to protect developers from alert fatigue!
        self.assertIn(prio_theoretical.priority_tier, ["P2 - Scheduled Sprint Fix", "P3 - Informational / Risk Accepted"])
        self.assertIn(prio_theoretical.ssvc_decision, ["TRACK_STAR", "TRACK"])

    def test_end_to_end_pipeline(self):
        """Test full pipeline processing on a sample finding."""
        sample_finding = {
            "id": "TEST-001",
            "title": "Apache Log4j2 RCE",
            "category": "CVE",
            "severity": "CRITICAL",
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "asset": "auth-service.prod.corp.com",
            "metadata": {
                "environment": "production",
                "tags": ["rce", "critical-infrastructure"]
            }
        }
        report = self.pipeline.process_finding(sample_finding)

        self.assertIsInstance(report, AdvisoryFindingReport)
        self.assertEqual(report.finding_id, "TEST-001")
        self.assertTrue(report.threat_intel.cisa_kev_listed)
        self.assertEqual(report.prioritization.priority_tier, "P0 - Immediate Action Required")
        self.assertEqual(report.prioritization.remediation_sla_hours, 24)
        self.assertIsNotNone(report.narrative)
        self.assertTrue(len(report.narrative.executive_headline) > 10)


if __name__ == "__main__":
    unittest.main()
