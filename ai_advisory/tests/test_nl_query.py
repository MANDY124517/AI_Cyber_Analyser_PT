import pytest
from ai_advisory.nl_query.compiler import NLQueryCompiler
from ai_advisory.nl_query.executor import DeterministicQueryExecutor
from ai_advisory.nl_query.pipeline import NLQueryPipeline
from ai_advisory.models import (
    FilterClause,
    StructuredFilterQuery,
    NLQueryResult
)


SAMPLE_FINDINGS = [
    {
        "id": "SEC-001",
        "title": "Apache Log4j JNDI Remote Code Execution",
        "severity": "CRITICAL",
        "category": "Supply Chain / CVE",
        "cvss_score": 10.0,
        "asset": "auth-service-prod.internal",
        "metadata": {"environment": "production"},
        "threat_intel": {
            "epss_score": 0.975,
            "epss_percentile": 0.999,
            "cisa_kev_listed": True
        },
        "prioritization": {
            "priority_tier": "P1",
            "ssvc_decision": "ACT",
            "composite_risk_score": 98.5
        }
    },
    {
        "id": "SEC-002",
        "title": "SQL Injection in User Search Parameter",
        "severity": "HIGH",
        "category": "SQL Injection",
        "cvss_score": 8.5,
        "asset": "legacy-portal.corp.net",
        "metadata": {"environment": "production"},
        "threat_intel": {
            "epss_score": 0.15,
            "epss_percentile": 0.70,
            "cisa_kev_listed": False
        },
        "prioritization": {
            "priority_tier": "P2",
            "ssvc_decision": "ATTEND",
            "composite_risk_score": 75.0
        }
    },
    {
        "id": "SEC-003",
        "title": "Server-Side Request Forgery via Image Fetcher",
        "severity": "MEDIUM",
        "category": "SSRF",
        "cvss_score": 6.5,
        "asset": "billing-worker-staging.internal",
        "metadata": {"environment": "staging"},
        "threat_intel": {
            "epss_score": 0.05,
            "epss_percentile": 0.40,
            "cisa_kev_listed": False
        },
        "prioritization": {
            "priority_tier": "P3",
            "ssvc_decision": "TRACK",
            "composite_risk_score": 48.0
        }
    },
    {
        "id": "SEC-004",
        "title": "Public Google Cloud Storage Bucket with Customer Data",
        "severity": "CRITICAL",
        "category": "Security Misconfiguration",
        "cvss_score": 9.1,
        "asset": "storage.googleapis.com/prod-backups",
        "metadata": {"environment": "production"},
        "threat_intel": {
            "epss_score": 0.45,
            "epss_percentile": 0.91,
            "cisa_kev_listed": False
        },
        "prioritization": {
            "priority_tier": "P1",
            "ssvc_decision": "ACT",
            "composite_risk_score": 92.0
        }
    }
]


def test_heuristic_compiler_severity():
    compiler = NLQueryCompiler()

    q1 = compiler.compile_sync("Show critical findings")
    assert any(c.field == "severity" and c.operator == "EQ" and c.value == "CRITICAL" for c in q1.clauses)

    q2 = compiler.compile_sync("Find critical and high severity vulnerabilities")
    assert any(c.field == "severity" and c.operator == "IN" and "CRITICAL" in c.value for c in q2.clauses)


def test_heuristic_compiler_threat_intel():
    compiler = NLQueryCompiler()

    q_epss = compiler.compile_sync("Show findings with EPSS > 40%")
    clause_epss = next((c for c in q_epss.clauses if c.field == "epss_score"), None)
    assert clause_epss is not None
    assert clause_epss.operator in ["GT", "GTE"]
    assert pytest.approx(clause_epss.value, 0.01) == 0.40

    q_kev = compiler.compile_sync("Find vulnerabilities listed on CISA KEV")
    clause_kev = next((c for c in q_kev.clauses if c.field == "cisa_kev_listed"), None)
    assert clause_kev is not None
    assert clause_kev.value is True

    q_cvss = compiler.compile_sync("Vulnerabilities with CVSS > 9.0")
    clause_cvss = next((c for c in q_cvss.clauses if c.field == "cvss_score"), None)
    assert clause_cvss is not None
    assert clause_cvss.value == 9.0


def test_heuristic_compiler_environment_and_asset():
    compiler = NLQueryCompiler()

    q_prod = compiler.compile_sync("Critical vulnerabilities in prod")
    assert any(c.field == "environment" and c.value == "production" for c in q_prod.clauses)
    assert any(c.field == "severity" and c.value == "CRITICAL" for c in q_prod.clauses)

    q_asset = compiler.compile_sync("Issues affecting auth service")
    assert any(c.field == "asset" and "auth" in str(c.value).lower() for c in q_asset.clauses)


def test_heuristic_compiler_categories():
    compiler = NLQueryCompiler()

    q_sql = compiler.compile_sync("Find SQL injection vulnerabilities")
    assert any(c.field == "category" and "SQL" in str(c.value) for c in q_sql.clauses)

    q_log4j = compiler.compile_sync("Show Log4j issues")
    assert any("Log4j" in str(c.value) for c in q_log4j.clauses)


def test_heuristic_compiler_sort_and_limit():
    compiler = NLQueryCompiler()

    q_top = compiler.compile_sync("Show top 5 findings by risk")
    assert q_top.limit == 5
    assert q_top.sort_by == "composite_risk_score"
    assert q_top.sort_order == "DESC"


def test_executor_operators():
    executor = DeterministicQueryExecutor()

    # EQ test
    ast_eq = StructuredFilterQuery(
        raw_query="severity EQ CRITICAL",
        clauses=[FilterClause(field="severity", operator="EQ", value="CRITICAL")],
        explanation="test"
    )
    res_eq = executor.execute(ast_eq, SAMPLE_FINDINGS)
    assert res_eq.total_matched == 2
    assert set(res_eq.matched_finding_ids) == {"SEC-001", "SEC-004"}

    # GT test
    ast_gt = StructuredFilterQuery(
        raw_query="cvss_score GT 9.0",
        clauses=[FilterClause(field="cvss_score", operator="GT", value=9.0)],
        explanation="test"
    )
    res_gt = executor.execute(ast_gt, SAMPLE_FINDINGS)
    assert set(res_gt.matched_finding_ids) == {"SEC-001", "SEC-004"}

    # CONTAINS test
    ast_contains = StructuredFilterQuery(
        raw_query="asset CONTAINS internal",
        clauses=[FilterClause(field="asset", operator="CONTAINS", value="internal")],
        explanation="test"
    )
    res_contains = executor.execute(ast_contains, SAMPLE_FINDINGS)
    assert set(res_contains.matched_finding_ids) == {"SEC-001", "SEC-003"}

    # IN test
    ast_in = StructuredFilterQuery(
        raw_query="severity IN [HIGH, MEDIUM]",
        clauses=[FilterClause(field="severity", operator="IN", value=["HIGH", "MEDIUM"])],
        explanation="test"
    )
    res_in = executor.execute(ast_in, SAMPLE_FINDINGS)
    assert set(res_in.matched_finding_ids) == {"SEC-002", "SEC-003"}

    # BETWEEN test
    ast_between = StructuredFilterQuery(
        raw_query="cvss_score BETWEEN [6.0, 9.0]",
        clauses=[FilterClause(field="cvss_score", operator="BETWEEN", value=[6.0, 9.0])],
        explanation="test"
    )
    res_between = executor.execute(ast_between, SAMPLE_FINDINGS)
    assert set(res_between.matched_finding_ids) == {"SEC-002", "SEC-003"}


def test_executor_logical_and_vs_or():
    executor = DeterministicQueryExecutor()

    # AND: severity == CRITICAL AND environment == staging (0 matches)
    ast_and = StructuredFilterQuery(
        raw_query="CRITICAL AND staging",
        logical_operator="AND",
        clauses=[
            FilterClause(field="severity", operator="EQ", value="CRITICAL"),
            FilterClause(field="environment", operator="EQ", value="staging")
        ],
        explanation="test"
    )
    res_and = executor.execute(ast_and, SAMPLE_FINDINGS)
    assert res_and.total_matched == 0

    # OR: severity == CRITICAL OR environment == staging (3 matches: SEC-001, SEC-003, SEC-004)
    ast_or = StructuredFilterQuery(
        raw_query="CRITICAL OR staging",
        logical_operator="OR",
        clauses=[
            FilterClause(field="severity", operator="EQ", value="CRITICAL"),
            FilterClause(field="environment", operator="EQ", value="staging")
        ],
        explanation="test"
    )
    res_or = executor.execute(ast_or, SAMPLE_FINDINGS)
    assert set(res_or.matched_finding_ids) == {"SEC-001", "SEC-003", "SEC-004"}


def test_executor_sorting_and_limit():
    executor = DeterministicQueryExecutor()

    ast_sort = StructuredFilterQuery(
        raw_query="All findings sorted by composite_risk_score top 2",
        clauses=[],
        sort_by="composite_risk_score",
        sort_order="DESC",
        limit=2,
        explanation="test"
    )
    res_sort = executor.execute(ast_sort, SAMPLE_FINDINGS)
    assert res_sort.total_matched == 4
    assert len(res_sort.matched_finding_ids) == 2
    assert res_sort.matched_finding_ids == ["SEC-001", "SEC-004"]


def test_pipeline_run_sync():
    pipeline = NLQueryPipeline()

    result = pipeline.run_sync("Show critical findings in prod with EPSS > 40%", SAMPLE_FINDINGS)
    assert result.total_matched == 2
    assert set(result.matched_finding_ids) == {"SEC-001", "SEC-004"}
    assert result.execution_time_ms >= 0.0
