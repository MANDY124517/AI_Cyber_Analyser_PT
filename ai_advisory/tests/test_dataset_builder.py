"""Unit and integration tests for Part 2 ML training dataset builder."""

from __future__ import annotations

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from ai_advisory.analytics.dataset_builder import (
    OUTPUT_COLUMNS,
    build_training_dataset,
)
from ai_advisory.dispatch.models import (
    ItemType,
    RejectionReason,
    ReviewState,
    SignoffRecord,
)


class TestDatasetBuilder(unittest.TestCase):
    """Validates offline fixture parsing, CVE joining, and leak-free CSV output."""

    def test_build_training_dataset_from_public_and_signoff_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            # 1. CISA KEV fixture
            (tdir / "cisa_kev.json").write_text(
                json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}),
                encoding="utf-8",
            )

            # 2. Exploit-DB fixture
            (tdir / "exploitdb_files.csv").write_text(
                "id,file,description,codes\n"
                "50592,exploits/java/remote/50592.py,Log4Shell,CVE-2021-44228;CVE-2024-9999\n",
                encoding="utf-8",
            )

            # 3. EPSS gzip CSV fixture
            epss_csv = (
                "#model_version:v2025.03.14,score_date:2026-12-01\n"
                "cve,epss,percentile\n"
                "CVE-2021-44228,0.9750,0.9999\n"
                "CVE-2024-9999,0.5200,0.9500\n"
                "CVE-2023-0001,0.0012,0.1200\n"
                "CVE-2023-0002,0.0020,0.1500\n"
            )
            with gzip.open(tdir / "epss_scores-current.csv.gz", "wt", encoding="utf-8") as gz:
                gz.write(epss_csv)

            # 4. NVD API 2.0 JSON fixture
            (tdir / "nvd_cves.json").write_text(
                json.dumps({
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2021-44228",
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L"}}
                                    ]
                                },
                            }
                        }
                    ]
                }),
                encoding="utf-8",
            )

            # 5. OWASP Benchmark fixture
            (tdir / "owasp_expectedresults-1.2.csv").write_text(
                "# test name, category, real vulnerability, cwe\n"
                "BenchmarkTest00001,sqli,true,89\n"
                "BenchmarkTest00002,sqli,false,89\n"
                "BenchmarkTest00003,xss,true,79\n"
                "BenchmarkTest00004,xss,false,79\n",
                encoding="utf-8",
            )

            # 6. Internal Milestone 5 SignoffRecords
            signoffs = [
                SignoffRecord(
                    item_id="SEC-100",
                    item_type=ItemType.FINDING,
                    title="Confirmed SQLi",
                    severity="CRITICAL",
                    current_state=ReviewState.APPROVED,
                    ai_original_remediation="Fix",
                    analyst_id="sec@corp.com",
                    context_metadata={"category": "SQL Injection", "cve_id": None},
                ),
                SignoffRecord(
                    item_id="SEC-101",
                    item_type=ItemType.FINDING,
                    title="WAF Filtered Alert",
                    severity="LOW",
                    current_state=ReviewState.REJECTED,
                    rejection_reason=RejectionReason.FALSE_POSITIVE,
                    ai_original_remediation="Ignore",
                    analyst_id="sec@corp.com",
                    context_metadata={"category": "XSS", "asset": "staging-app"},
                ),
            ]

            df, summary = build_training_dataset(
                training_dir=tdir,
                signoff_records=signoffs,
                max_rows_per_source=100,
                include_unscanned_owasp=True,
            )

            self.assertEqual(list(df.columns), OUTPUT_COLUMNS)
            self.assertFalse(df["label"].isna().any())
            self.assertGreater(summary.total_rows, 0)
            self.assertGreater(summary.true_positive_rows, 0)
            self.assertGreater(summary.false_positive_rows, 0)
            self.assertEqual(summary.source_counts["owasp_benchmark"], 4)
            self.assertEqual(summary.source_counts["threat_intel_cve"], 4)
            self.assertEqual(summary.source_counts["internal_signoff_override"], 2)
            # Internal analyst overrides carry higher weight than public benchmark rows
            override_weights = df.loc[df["source"] == "internal_signoff_override", "sample_weight"].unique().tolist()
            self.assertEqual(override_weights, [3.0])
            self.assertTrue((tdir / "fp_training_dataset.csv").exists())
