"""FastAPI REST API server for CyberTriage AI security finding analysis, grounding, and advisory workflows."""

import os
import sys
import json
import time
import asyncio
import logging
from collections import deque
from contextlib import asynccontextmanager
from typing import List, Dict, Any, Optional, Callable, Awaitable, Tuple

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(PROJECT_ROOT, ".env"), override=False)
except ImportError:
    pass

LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
os.makedirs(LOGS_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOGS_DIR, "server.log")

# Configure logging to both console and file
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("CyberTriageServer")

from fastapi import APIRouter, FastAPI, HTTPException, Body, Response, Request, Query, Security, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from api.auth import (
    OTPCooldownError,
    OTPVerificationError,
    SESSION_COOKIE_NAME,
    get_optional_session_info,
    otp_manager,
    verify_api_token,
)
from api.email_delivery import EmailDeliveryError
from models import SecurityFinding, FindingAnalysis, EnrichedFinding, BatchReport, Priority
from pipeline.runner import FindingsPipelineRunner
from pipeline.ai_engine import CybersecurityAIEngine
from schema.security_engine_schema import SecurityContextPayload
from schema.grounded_response_schema import GroundedAIResponse
from schema.normalizer import SecurityEngineNormalizer
from schema.json_schemas import get_security_context_json_schema, get_grounded_response_json_schema
from grounding.evaluator import GroundingEvaluator
from grounding.models import GroundingEvaluationResult
from benchmark.runner import BenchmarkRunner
from benchmark.metrics import ModelBenchmarkResult
from ai_advisory.correlation import CorrelationPipeline
from ai_advisory.attack_path import AttackPathPipeline
from ai_advisory.nl_query import NLQueryPipeline
from ai_advisory.next_check import NextCheckPipeline, suggest_next_checks
from ai_advisory.analytics import (
    AnalyticsPipeline,
    ClassifierMetrics,
    ClassifierStatus,
    DriftSnapshot,
    FalsePositivePrediction,
    PostureDriftReport,
)
from ai_advisory.dispatch import (
    DispatchService,
    ReviewState,
    DispatchTarget,
    RejectionReason,
    ItemType,
    SignoffRecord,
    DispatchReceipt,
    AuditEvent,
    TransitionRequest,
    DispatchRequest,
    StateTransitionError,
)
from ai_advisory.models import (
    CorrelationReport, CorrelationCluster, AttackPathReport, AttackPath,
    StructuredFilterQuery, NLQueryResult, FindingNextCheckPlan, BatchNextCheckReport
)

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Ensure default findings are initialized when the FastAPI app starts."""
    _init_default_findings()
    yield


app = FastAPI(
    title="CyberTriage AI Security Finding Analysis & Grounding API",
    description="Automated AI triage, deterministic grounding verification, formal schema validation, and Ollama model benchmarking",
    version="2.0.0",
    lifespan=_lifespan,
)

# Public Email OTP / Session Auth router & Authenticated /api/* router
auth_router = APIRouter(prefix="/api/auth", tags=["Authentication"])
api_router = APIRouter(dependencies=[Security(verify_api_token)])


class OTPRequestPayload(BaseModel):
    """Payload to request a new single-use email verification token."""

    email: str


class OTPVerifyPayload(BaseModel):
    """Payload to verify an emailed OTP and establish an authenticated session."""

    email: str
    code: str


@auth_router.get("/session", response_model=Dict[str, Any])
async def get_auth_session(session_info: Dict[str, Any] = Depends(get_optional_session_info)) -> Dict[str, Any]:
    """Return current authentication state and configured email OTP delivery metadata."""
    return session_info


@auth_router.post("/request-token", response_model=Dict[str, Any])
async def request_email_otp(payload: OTPRequestPayload) -> Dict[str, Any]:
    """Generate and email a new single-use verification code for the user's session."""
    try:
        return await asyncio.to_thread(otp_manager.request_challenge, payload.email)
    except OTPCooldownError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@auth_router.post("/verify-token", response_model=Dict[str, Any])
async def verify_email_otp(payload: OTPVerifyPayload, response: Response) -> Dict[str, Any]:
    """Verify emailed OTP code and issue an HttpOnly signed session cookie + bearer token."""
    try:
        session = otp_manager.verify_challenge(payload.email, payload.code)
    except OTPVerificationError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    cookie_secure = os.getenv("AUTH_COOKIE_SECURE", "false").strip().lower() in {"1", "true", "yes"}
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session.token,
        max_age=session.ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=cookie_secure,
        path="/",
    )
    logger.info(f"Authenticated email OTP session started for {session.email} (expires {session.expires_at}).")
    return {
        "authenticated": True,
        "email": session.email,
        "access_token": session.token,
        "expires_at": session.expires_at,
        "ttl_seconds": session.ttl_seconds,
    }


@auth_router.post("/logout", response_model=Dict[str, Any])
async def logout_session(request: Request, response: Response) -> Dict[str, Any]:
    """Revoke active session token and clear cookie so next login requires a fresh email OTP."""
    revoked = False
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        revoked = otp_manager.revoke_session_token(cookie_token) or revoked

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer_val = auth_header[7:].strip()
        revoked = otp_manager.revoke_session_token(bearer_val) or revoked

    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    logger.info("Authenticated session signed out and session cookie cleared.")
    return {"authenticated": False, "revoked": revoked}


@app.get("/health", response_model=Dict[str, str])
async def health_check() -> Dict[str, str]:
    """Public liveness check endpoint for container and CI health probes."""
    return {"status": "ok"}

# Request logging and no-cache middleware for local development
@app.middleware("http")
async def log_requests(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Log HTTP request latency and apply no-cache headers for local development."""
    start_time = time.time()
    response = await call_next(request)
    duration_ms = round((time.time() - start_time) * 1000, 2)
    logger.info(f"{request.client.host if request.client else 'client'} - \"{request.method} {request.url.path}\" {response.status_code} ({duration_ms}ms)")
    
    # Invalidate cache for frontend assets in development so changes reflect immediately
    if request.url.path.endswith((".js", ".css", ".html")) or request.url.path == "/" or request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        
    return response

# Enable CORS with explicit origins (supports HttpOnly session cookies securely)
_cors_origins_raw = os.getenv("CORS_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000")
_cors_origins = [origin.strip() for origin in _cors_origins_raw.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_PATH = os.path.join(PROJECT_ROOT, "static")

# Global runner instance
runner = FindingsPipelineRunner()
grounding_evaluator = GroundingEvaluator()
benchmark_runner = BenchmarkRunner()
correlation_pipeline = CorrelationPipeline()
nl_query_pipeline = NLQueryPipeline()
next_check_pipeline = NextCheckPipeline()
dispatch_service = DispatchService()
analytics_pipeline = AnalyticsPipeline()

# In-memory store of enriched findings for interactive updates
state: Dict[str, EnrichedFinding] = {}
correlation_clusters: Dict[str, CorrelationCluster] = {}
latest_correlation_report: Optional[CorrelationReport] = None
cluster_findings_snapshot: Dict[str, Dict[str, Any]] = {}
attack_paths_store: Dict[str, AttackPath] = {}
latest_attack_path_report: Optional[AttackPathReport] = None


def _init_default_findings() -> None:
    """Load default findings if state is empty, pre-enriching with real-world threat intel and deterministic priority."""
    if not state:
        try:
            findings = runner.load_findings()
            for f in findings:
                intel_dict, prio_dict = runner.enrich_threat_intel(f)
                state[f.id] = EnrichedFinding(
                    finding=f,
                    analysis=None,
                    threat_intel=intel_dict,
                    prioritization=prio_dict
                )
            logger.info(f"Loaded {len(state)} security findings into active state with threat intel.")
        except Exception as e:
            logger.warning(f"Could not load default findings: {e}")

# Initialize on module import
_init_default_findings()


@api_router.get("/api/threat-intel/{cve_id}")
async def get_threat_intel_cve(cve_id: str) -> Dict[str, Any]:
    """Live threat intel lookup for a given CVE ID (FIRST.org EPSS + CISA KEV)."""
    intel = runner.advisory_intel.get_intel_for_cve(cve_id)
    return intel.model_dump(mode="json")


class CustomFindingRequest(BaseModel):
    """Request payload for submitting an ad-hoc custom security finding."""

    title: str
    category: str = "General Vulnerability"
    severity: str = "HIGH"
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    asset: str = "target-service.internal"
    endpoint: Optional[str] = None
    component: Optional[str] = None
    evidence: Dict[str, Any] = {}
    description: Optional[str] = None


class GroundingEvaluationRequest(BaseModel):
    """Request payload for running deterministic grounding verification."""

    analysis: Dict[str, Any]
    context: Dict[str, Any]
    model_name: Optional[str] = None


@api_router.get("/api/findings", response_model=List[EnrichedFinding])
async def get_findings() -> List[EnrichedFinding]:
    """Retrieve all findings with their current analysis status."""
    return list(state.values())


@api_router.get("/api/findings/{finding_id}", response_model=EnrichedFinding)
async def get_finding(finding_id: str) -> EnrichedFinding:
    """Retrieve a single finding and its analysis."""
    fid = finding_id.upper()
    if fid not in state:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    return state[fid]

@api_router.post("/api/findings/import", response_model=Dict[str, Any])
async def import_findings(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Import an array of raw findings or scanner output into the active session."""
    global latest_correlation_report, latest_attack_path_report
    imported_count = 0
    errors = []
    import uuid

    for idx, item in enumerate(items):
        try:
            if not item.get("id"):
                item["id"] = f"INGEST-{uuid.uuid4().hex[:6].upper()}"
            if not item.get("timestamp"):
                from datetime import datetime, timezone
                item["timestamp"] = datetime.now(timezone.utc).isoformat()
            
            finding = SecurityFinding.model_validate(item)
            finding.id = finding.id.upper()
            intel_dict, prio_dict = runner.enrich_threat_intel(finding)
            state[finding.id] = EnrichedFinding(
                finding=finding,
                analysis=None,
                threat_intel=intel_dict,
                prioritization=prio_dict,
            )
            imported_count += 1
        except Exception as e:
            errors.append(f"Item #{idx}: {str(e)}")

    correlation_clusters.clear()
    cluster_findings_snapshot.clear()
    latest_correlation_report = None
    attack_paths_store.clear()
    latest_attack_path_report = None

    logger.info(f"Imported {imported_count} findings via API.")
    return {
        "status": "success",
        "imported": imported_count,
        "total_active": len(state),
        "errors": errors
    }

@api_router.delete("/api/findings", response_model=Dict[str, Any])
async def clear_all_findings() -> Dict[str, Any]:
    """Clear all active findings from memory."""
    global latest_correlation_report, latest_attack_path_report
    count = len(state)
    state.clear()
    correlation_clusters.clear()
    cluster_findings_snapshot.clear()
    latest_correlation_report = None
    attack_paths_store.clear()
    latest_attack_path_report = None
    logger.info(f"Cleared all {count} findings from memory.")
    return {"status": "success", "cleared": count}

@api_router.delete("/api/findings/{finding_id}", response_model=Dict[str, Any])
async def delete_finding(finding_id: str) -> Dict[str, Any]:
    """Delete a specific finding by ID."""
    global latest_correlation_report, latest_attack_path_report
    fid = finding_id.upper()
    if fid in state:
        del state[fid]
        correlation_clusters.clear()
        cluster_findings_snapshot.clear()
        latest_correlation_report = None
        attack_paths_store.clear()
        latest_attack_path_report = None
        return {"status": "success", "deleted": fid}
    raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

@api_router.post("/api/analyze/{finding_id}", response_model=EnrichedFinding)
async def analyze_finding(
    finding_id: str,
    model: Optional[str] = Query(None, description="Target Ollama model")
) -> EnrichedFinding:
    """Run AI analysis on a specific finding."""
    fid = finding_id.upper()
    if fid not in state:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    
    enriched = await runner.analyze_single(state[fid].finding, target_model=model)
    state[fid] = enriched
    return enriched

@api_router.post("/api/analyze-grounded/{finding_id}", response_model=GroundedAIResponse)
async def analyze_grounded(
    finding_id: str,
    model: Optional[str] = Query(None, description="Target Ollama model"),
    guardian: Optional[bool] = Query(None, description="Enable IBM Granite Guardian 3 verification")
) -> GroundedAIResponse:
    """Run AI analysis on a specific finding with deterministic grounding evaluation & Granite Guardian audit."""
    fid = finding_id.upper()
    if fid not in state:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    
    grounded_res = await runner.analyze_grounded(
        state[fid].finding,
        target_model=model,
        enable_guardian=guardian
    )
    intel_dict, prio_dict = runner.enrich_threat_intel(state[fid].finding)
    next_checks = []
    if grounded_res.analysis:
        grounded_res.analysis.epss_score = intel_dict.get("epss_score")
        grounded_res.analysis.epss_percentile = intel_dict.get("epss_percentile")
        grounded_res.analysis.cisa_kev_listed = intel_dict.get("cisa_kev_listed", False)
        grounded_res.analysis.ssvc_decision = prio_dict.get("ssvc_decision")
        grounded_res.analysis.composite_risk_score = prio_dict.get("composite_risk_score")
        grounded_res.analysis.remediation_sla_hours = prio_dict.get("remediation_sla_hours")
        grounded_res.analysis.prioritization_rationale = prio_dict.get("decision_rationale")
        next_checks = grounded_res.analysis.next_checks

    state[fid] = EnrichedFinding(
        finding=state[fid].finding,
        analysis=grounded_res.analysis,
        threat_intel=intel_dict,
        prioritization=prio_dict,
        next_checks=next_checks,
    )
    return grounded_res

@api_router.post("/api/guardian/audit/{finding_id}")
async def audit_finding_with_guardian(
    finding_id: str,
    guardian_model: Optional[str] = Query(None, description="Granite Guardian model")
) -> Dict[str, Any]:
    """Run IBM Granite Guardian 3 (8B) safety, grounding, and anti-jailbreak audit."""
    from grounding.guardian import GraniteGuardianVerifier
    fid = finding_id.upper()
    if fid not in state:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    
    target = state[fid].finding
    if not state[fid].analysis:
        enriched = await runner.analyze_single(target)
        state[fid] = enriched
    
    analysis = state[fid].analysis
    context_text = f"Asset: {target.asset}. Ports/Evidence: {json.dumps(target.evidence)}. Severity: {target.severity}."
    analysis_text = f"{analysis.explanation} {analysis.recommended_remediation.permanent_fix}"
    
    verifier = GraniteGuardianVerifier(guardian_model=guardian_model)
    audit_res = await verifier.audit_finding(
        context_text=context_text,
        ai_response_text=analysis_text,
        raw_telemetry=json.dumps(target.evidence)
    )
    return audit_res.model_dump(mode="json")

@api_router.post("/api/analyze-all", response_model=BatchReport)
async def analyze_all() -> BatchReport:
    """Batch analyze all findings in the dataset."""
    if not state:
        return runner.compile_report([])
    findings = [item.finding for item in state.values()]
    report = await runner.run_batch(findings)
    for enriched in report.findings:
        state[enriched.finding.id] = enriched
    return report

@api_router.post("/api/analyze-custom", response_model=EnrichedFinding)
async def analyze_custom(req: CustomFindingRequest) -> EnrichedFinding:
    """Analyze an ad-hoc custom security finding or payload."""
    import uuid
    custom_id = f"CUSTOM-{uuid.uuid4().hex[:6].upper()}"
    
    evidence_dict = dict(req.evidence)
    if req.description:
        evidence_dict["user_description"] = req.description

    finding = SecurityFinding(
        id=custom_id,
        title=req.title,
        category=req.category,
        severity=req.severity, # type: ignore
        cve_id=req.cve_id,
        cvss_score=req.cvss_score,
        asset=req.asset,
        component=req.component,
        endpoint=req.endpoint,
        discovery_tool="Ad-Hoc Custom Sandbox Input",
        timestamp="2026-09-18T12:00:00Z",
        evidence=evidence_dict
    )
    
    intel_dict, prio_dict = runner.enrich_threat_intel(finding)
    analysis = await runner.engine.analyze_finding(finding)

    # Deterministic priority alignment using Priority enum
    prio_tier = prio_dict.get("priority_tier", Priority.P1.tier_label)
    analysis.suggested_priority = Priority.from_str(prio_tier, default=Priority.P1)

    analysis.epss_score = intel_dict.get("epss_score")
    analysis.epss_percentile = intel_dict.get("epss_percentile")
    analysis.cisa_kev_listed = intel_dict.get("cisa_kev_listed", False)
    analysis.ssvc_decision = prio_dict.get("ssvc_decision")
    analysis.composite_risk_score = prio_dict.get("composite_risk_score")
    analysis.remediation_sla_hours = prio_dict.get("remediation_sla_hours")
    analysis.prioritization_rationale = prio_dict.get("decision_rationale")
    next_checks = suggest_next_checks(finding, mitre_techniques=analysis.mitre_tactics_techniques)
    analysis.next_checks = next_checks

    enriched = EnrichedFinding(
        finding=finding,
        analysis=analysis,
        threat_intel=intel_dict,
        prioritization=prio_dict,
        next_checks=next_checks,
    )
    state[custom_id] = enriched
    return enriched

# ============================================================================
# Phase 3 / Milestone 1: Finding Correlation & Deduplication Endpoints
# ============================================================================

@api_router.post("/api/correlation/cluster", response_model=CorrelationReport)
async def cluster_findings(
    items: Optional[List[Dict[str, Any]]] = None,
    threshold: float = Query(0.65, ge=0.1, le=1.0, description="Similarity threshold for clustering")
) -> CorrelationReport:
    """
    Deterministically cluster findings by root-cause (fast, no LLM call).
    Uses current findings in session state if items not provided.
    """
    global latest_correlation_report
    target_findings = items if items is not None else [item.finding.model_dump() for item in state.values()]
    enrichment_map = {}
    for fid, item in state.items():
        prio = item.prioritization or {}
        comp_score = prio.get("composite_risk_score")
        if comp_score is None:
            comp_score = 0.0
        enrichment_map[fid] = {
            "composite_risk_score": float(comp_score),
            "ssvc_decision": prio.get("ssvc_decision"),
        }

    pipeline = CorrelationPipeline(clusterer=correlation_pipeline.clusterer)
    pipeline.clusterer.similarity_threshold = threshold
    report = pipeline.clusterer.cluster_findings(target_findings, enrichment_map=enrichment_map)

    correlation_clusters.clear()
    cluster_findings_snapshot.clear()
    for f in target_findings:
        fid = f.get("id") if isinstance(f, dict) else getattr(f, "id", None)
        if fid:
            cluster_findings_snapshot[fid] = f if isinstance(f, dict) else f.model_dump(mode="json")
    for cl in report.clusters:
        correlation_clusters[cl.cluster_id] = cl

    latest_correlation_report = report
    logger.info(f"Clustered {report.total_raw_findings} findings into {report.total_clusters} root-cause groups ({report.noise_reduction_percentage}% noise reduction).")
    return report


@api_router.post("/api/correlation/cluster-with-narrative", response_model=CorrelationReport)
async def cluster_findings_with_narrative(
    items: Optional[List[Dict[str, Any]]] = None,
    threshold: float = Query(0.65, ge=0.1, le=1.0)
) -> CorrelationReport:
    """
    Cluster findings deterministically and generate grounded AI root-cause narratives,
    fleet-wide blast radius calculations, and unified remediation strategies.
    """
    global latest_correlation_report
    target_findings = items if items is not None else [item.finding.model_dump() for item in state.values()]
    enrichment_map = {}
    for fid, item in state.items():
        prio = item.prioritization or {}
        comp_score = prio.get("composite_risk_score")
        if comp_score is None:
            comp_score = 0.0
        enrichment_map[fid] = {
            "composite_risk_score": float(comp_score),
            "ssvc_decision": prio.get("ssvc_decision"),
        }

    correlation_pipeline.clusterer.similarity_threshold = threshold
    report = await correlation_pipeline.correlate_async(
        findings=target_findings,
        enrichment_map=enrichment_map,
        generate_narratives=True
    )

    correlation_clusters.clear()
    cluster_findings_snapshot.clear()
    for f in target_findings:
        fid = f.get("id") if isinstance(f, dict) else getattr(f, "id", None)
        if fid:
            cluster_findings_snapshot[fid] = f if isinstance(f, dict) else f.model_dump(mode="json")
    for cl in report.clusters:
        correlation_clusters[cl.cluster_id] = cl

    latest_correlation_report = report
    return report


@api_router.get("/api/correlation/clusters", response_model=CorrelationReport)
async def get_correlation_clusters() -> CorrelationReport:
    """Retrieve the latest finding correlation report and root-cause clusters."""
    global latest_correlation_report
    if latest_correlation_report is not None:
        return latest_correlation_report

    # Generate initial clusters on demand
    target_findings = [item.finding.model_dump() for item in state.values()]
    enrichment_map = {
        fid: {
            "composite_risk_score": float((item.prioritization or {}).get("composite_risk_score") or 0.0),
            "ssvc_decision": (item.prioritization or {}).get("ssvc_decision"),
        }
        for fid, item in state.items()
    }
    report = await correlation_pipeline.correlate_async(
        findings=target_findings,
        enrichment_map=enrichment_map,
        generate_narratives=True
    )
    correlation_clusters.clear()
    cluster_findings_snapshot.clear()
    for f in target_findings:
        fid = f.get("id") if isinstance(f, dict) else getattr(f, "id", None)
        if fid:
            cluster_findings_snapshot[fid] = f if isinstance(f, dict) else f.model_dump(mode="json")
    for cl in report.clusters:
        correlation_clusters[cl.cluster_id] = cl

    latest_correlation_report = report
    return report


@api_router.get("/api/correlation/clusters/{cluster_id}")
async def get_correlation_cluster(cluster_id: str) -> Dict[str, Any]:
    """Retrieve details and constituent findings for a specific cluster."""
    cid = cluster_id.upper()
    if cid not in correlation_clusters:
        raise HTTPException(status_code=404, detail=f"Correlation cluster '{cluster_id}' not found")
    
    cl = correlation_clusters[cid]
    member_records = []
    for fid in cl.finding_ids:
        if fid in cluster_findings_snapshot:
            member_records.append(cluster_findings_snapshot[fid])
        elif fid in state:
            member_records.append(state[fid].model_dump(mode="json"))
    return {
        "cluster": cl.model_dump(mode="json"),
        "findings": member_records
    }


# ============================================================================
# Milestone 2: Attack-Path Chaining & Lateral Movement Endpoints
# ============================================================================

@api_router.post("/api/attack-paths/generate", response_model=AttackPathReport)
async def generate_attack_paths(
    findings: Optional[List[Dict[str, Any]]] = Body(None),
    narrative: bool = Query(True, description="Generate AI breach narratives for discovered attack paths")
) -> AttackPathReport:
    """
    Deterministically discover multi-hop attack paths, identify critical choke points,
    and generate grounded breach narratives.
    """
    global latest_attack_path_report, attack_paths_store

    target_findings = findings if findings is not None else [item.finding.model_dump() for item in state.values()]
    pipeline = AttackPathPipeline(findings=target_findings)
    report = await pipeline.run(generate_narratives=narrative)

    attack_paths_store.clear()
    for p in report.paths:
        attack_paths_store[p.path_id] = p

    latest_attack_path_report = report
    return report


@api_router.get("/api/attack-paths", response_model=AttackPathReport)
async def get_attack_paths() -> AttackPathReport:
    """Retrieve the latest attack-path chaining analysis report."""
    global latest_attack_path_report, attack_paths_store
    if latest_attack_path_report is not None:
        return latest_attack_path_report

    target_findings = [item.finding.model_dump() for item in state.values()]
    pipeline = AttackPathPipeline(findings=target_findings)
    report = await pipeline.run(generate_narratives=True)

    attack_paths_store.clear()
    for p in report.paths:
        attack_paths_store[p.path_id] = p

    latest_attack_path_report = report
    return report


@api_router.get("/api/attack-paths/{path_id}", response_model=AttackPath)
async def get_attack_path_by_id(path_id: str) -> AttackPath:
    """Retrieve full details, hops, choke point rationale, and narrative for a specific attack path."""
    global latest_attack_path_report, attack_paths_store
    pid = path_id.upper()
    if pid not in attack_paths_store:
        if not attack_paths_store:
            # Generate asynchronously if store is empty
            target_findings = [item.finding.model_dump() for item in state.values()]
            pipeline = AttackPathPipeline(findings=target_findings)
            report = await pipeline.run(generate_narratives=True)
            attack_paths_store.clear()
            for p in report.paths:
                attack_paths_store[p.path_id] = p
            latest_attack_path_report = report

        if pid not in attack_paths_store:
            raise HTTPException(status_code=404, detail=f"Attack path '{path_id}' not found")

    return attack_paths_store[pid]


class NLQueryRequest(BaseModel):
    """Request payload containing a natural-language security query string."""

    query: str


# ============================================================================
# NATURAL LANGUAGE QUERY (NL-TO-FILTER) ENDPOINTS
# ============================================================================
@api_router.post("/api/query/natural-language", response_model=NLQueryResult)
async def query_natural_language(req: NLQueryRequest) -> NLQueryResult:
    """Compile a natural-language query into a strongly typed Filter AST and evaluate deterministically."""
    _init_default_findings()
    raw_findings = [item.model_dump() for item in state.values()]
    try:
        result = await nl_query_pipeline.run(req.query, raw_findings)
        return result
    except Exception as e:
        logger.error(f"Natural language query execution failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Query failed: {str(e)}")


@api_router.post("/api/query/structured", response_model=NLQueryResult)
async def query_structured(query_filter: StructuredFilterQuery) -> NLQueryResult:
    """Execute a pre-compiled StructuredFilterQuery AST directly against the verified finding inventory."""
    _init_default_findings()
    raw_findings = [item.model_dump() for item in state.values()]
    try:
        result = nl_query_pipeline.execute_structured(query_filter, raw_findings)
        return result
    except Exception as e:
        logger.error(f"Structured query execution failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Structured filter execution failed: {str(e)}")


@api_router.get("/api/query/fields")
async def get_query_fields() -> Dict[str, Any]:
    """Return catalog of filterable fields, supported operators, types, and sample queries."""
    return {
        "fields": [
            {"field": "severity", "type": "string", "operators": ["EQ", "NEQ", "IN", "NOT_IN"], "description": "Finding severity level (CRITICAL, HIGH, MEDIUM, LOW)"},
            {"field": "cvss_score", "type": "float", "operators": ["EQ", "NEQ", "GT", "GTE", "LT", "LTE", "BETWEEN"], "description": "CVSS v3.1 base score (0.0 - 10.0)"},
            {"field": "epss_score", "type": "float", "operators": ["EQ", "NEQ", "GT", "GTE", "LT", "LTE", "BETWEEN"], "description": "EPSS exploit probability (0.0 - 1.0)"},
            {"field": "epss_percentile", "type": "float", "operators": ["EQ", "NEQ", "GT", "GTE", "LT", "LTE", "BETWEEN"], "description": "EPSS percentile ranking (0.0 - 1.0)"},
            {"field": "cisa_kev_listed", "type": "boolean", "operators": ["EQ", "NEQ"], "description": "Whether vulnerability is listed on CISA KEV catalog"},
            {"field": "asset", "type": "string", "operators": ["EQ", "NEQ", "CONTAINS", "IN"], "description": "Target hostname, service, or asset"},
            {"field": "environment", "type": "string", "operators": ["EQ", "NEQ", "IN"], "description": "Deployment environment (production, staging, development, internal)"},
            {"field": "category", "type": "string", "operators": ["EQ", "NEQ", "CONTAINS", "IN"], "description": "Vulnerability category (e.g. Injection, IAM, Supply Chain)"},
            {"field": "status", "type": "string", "operators": ["EQ", "NEQ", "IN"], "description": "Remediation lifecycle status (OPEN, IN_PROGRESS, RESOLVED, SUPPRESSED)"},
            {"field": "priority_tier", "type": "string", "operators": ["EQ", "NEQ", "IN"], "description": "Triage tier (P0, P1, P2, P3)"},
            {"field": "ssvc_decision", "type": "string", "operators": ["EQ", "NEQ", "IN"], "description": "CISA SSVC decision (ACT, ATTEND, TRACK*)"},
            {"field": "composite_risk_score", "type": "float", "operators": ["EQ", "NEQ", "GT", "GTE", "LT", "LTE", "BETWEEN"], "description": "Synthesized risk score (0 - 100)"},
            {"field": "component", "type": "string", "operators": ["EQ", "NEQ", "CONTAINS"], "description": "Affected software component, library, or package"},
            {"field": "title", "type": "string", "operators": ["CONTAINS", "EQ"], "description": "Finding title text search"},
            {"field": "finding_id", "type": "string", "operators": ["EQ", "NEQ", "IN"], "description": "Unique finding ID (e.g. SEC-001)"}
        ],
        "operators": ["EQ", "NEQ", "GT", "GTE", "LT", "LTE", "CONTAINS", "IN", "NOT_IN", "BETWEEN"],
        "sample_queries": [
            "Show critical findings in prod",
            "Findings with EPSS > 40%",
            "Find vulnerabilities listed on CISA KEV",
            "Show all SQL injection or Log4j vulnerabilities",
            "List top 5 findings by composite risk score"
        ]
    }


# ==============================================================================
# Milestone 4: Next-Check Advisory Scanner Suggester Endpoints
# ==============================================================================
@api_router.get("/api/next-checks/rules")
async def get_next_check_rules() -> Dict[str, Any]:
    """Return catalog of all baseline security verification rules."""
    rules = next_check_pipeline.get_catalog_rules()
    return {"total_rules": len(rules), "rules": [r.model_dump() for r in rules]}


@api_router.post("/api/next-checks/plan/{finding_id}", response_model=FindingNextCheckPlan)
async def generate_next_check_plan(
    finding_id: str,
    use_ai: bool = Query(False, description="Use live LLM tailoring instead of deterministic fallback")
) -> FindingNextCheckPlan:
    """Generate a prioritized next-check verification plan for a specific finding."""
    _init_default_findings()
    fid = finding_id.upper()
    if fid not in state:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

    finding = state[fid].finding
    try:
        if use_ai:
            plan = await next_check_pipeline.plan_for_finding(finding)
        else:
            plan = next_check_pipeline.plan_for_finding_sync(finding)
        return plan
    except Exception as e:
        logger.error(f"Failed to generate next-check plan for {finding_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Next-check planning failed: {str(e)}")


@api_router.post("/api/next-checks/batch", response_model=BatchNextCheckReport)
async def generate_next_checks_batch(
    safe_only: bool = Query(False, description="Filter suggestions to only SAFE_READ_ONLY checks")
) -> BatchNextCheckReport:
    """Generate global verification playbook across all active findings."""
    _init_default_findings()
    findings = [item.finding for item in state.values()]
    try:
        report = next_check_pipeline.plan_batch_sync(findings)
        if safe_only:
            filtered_plans = []
            for p in report.plans:
                safe_suggs = [s for s in p.suggestions if s.safety_rating == "SAFE_READ_ONLY"]
                filtered_p = p.model_copy()
                filtered_p.suggestions = safe_suggs
                filtered_p.total_checks = len(safe_suggs)
                filtered_p.intrusive_checks_count = 0
                filtered_p.low_impact_count = 0
                filtered_plans.append(filtered_p)
            report.plans = filtered_plans
            report.total_checks_generated = sum(p.total_checks for p in filtered_plans)
            report.intrusive_count = 0
            report.low_impact_count = 0
        return report
    except Exception as e:
        logger.error(f"Batch next-check planning failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Batch next-check planning failed: {str(e)}")


# ==============================================================================
# Milestone 5: Human-in-the-Loop Sign-off & Enterprise Dispatch Endpoints
# ==============================================================================
def _build_finding_signoff_payload(item: EnrichedFinding) -> Tuple[str, Dict[str, Any]]:
    """Build deterministic sign-off remediation text and context metadata from an EnrichedFinding."""
    remediation_text = "Apply security patch or configuration update per advisory instructions."
    code_patch: Optional[str] = None
    if item.analysis and item.analysis.recommended_remediation:
        rec = item.analysis.recommended_remediation
        code_patch = rec.code_sample_patch
        remediation_text = (
            f"SHORT TERM:\n{rec.immediate_mitigation}\n\n"
            f"LONG TERM:\n{rec.permanent_fix}\n\n"
            f"PATCH/CONFIG CODE:\n{code_patch or 'None'}"
        )

    meta: Dict[str, Any] = {
        "asset": item.finding.asset,
        "cve_id": item.finding.cve_id,
        "endpoint": item.finding.endpoint,
        "component": item.finding.component,
        "category": item.finding.category,
        "composite_risk_score": (item.prioritization or {}).get("composite_risk_score"),
        "ssvc_decision": (item.prioritization or {}).get("ssvc_decision"),
        "suggested_priority": (
            item.analysis.suggested_priority.value
            if item.analysis and item.analysis.suggested_priority
            else None
        ),
        "code_sample_patch": code_patch,
    }
    return remediation_text, meta


def _sync_finding_signoff(fid: str, item: EnrichedFinding) -> None:
    """Incrementally register or refresh a single finding in the sign-off registry."""
    remediation_text, meta = _build_finding_signoff_payload(item)
    dispatch_service.upsert_pending_proposal(
        item_id=fid,
        item_type=ItemType.FINDING,
        title=item.finding.title,
        severity=item.finding.severity,
        ai_original_remediation=remediation_text,
        context_metadata=meta,
        auto_submit_for_review=True,
    )


def _populate_default_signoff_items() -> None:
    """Incrementally sync findings, correlation clusters, and attack paths into the signoff registry."""
    _init_default_findings()

    # 1. Findings
    for fid, item in state.items():
        _sync_finding_signoff(fid, item)

    # 2. Clusters
    for cid, cluster in correlation_clusters.items():
        cluster_remediation = (
            cluster.narrative.unified_remediation_strategy
            if cluster.narrative else "Apply unified patch across all member services."
        )
        dispatch_service.upsert_pending_proposal(
            item_id=cid,
            item_type=ItemType.CORRELATION_CLUSTER,
            title=cluster.title,
            severity=cluster.max_severity,
            ai_original_remediation=cluster_remediation,
            context_metadata={
                "affected_assets": cluster.affected_assets,
                "cve_id": cluster.cve_id,
                "affected_component": cluster.affected_component,
                "root_cause_type": cluster.root_cause_type,
                "max_composite_risk": cluster.max_composite_risk,
                "highest_ssvc_decision": cluster.highest_ssvc_decision,
            },
            auto_submit_for_review=True,
        )

    # 3. Attack Paths
    for pid, path in attack_paths_store.items():
        path_remediation = (
            f"CHOKE POINT REMEDIATION ({path.choke_point_finding_id} on {path.choke_point_asset}):\n"
            f"{path.choke_point_rationale}\n\n"
            f"ACTION:\n"
            f"{path.narrative.choke_point_action if path.narrative else 'Sever ingress exposure immediately.'}"
        )
        dispatch_service.upsert_pending_proposal(
            item_id=pid,
            item_type=ItemType.ATTACK_PATH,
            title=path.title,
            severity="CRITICAL" if path.composite_path_score >= 80 else "HIGH",
            ai_original_remediation=path_remediation,
            context_metadata={
                "target_crown_jewel": path.target_crown_jewel,
                "choke_point_finding_id": path.choke_point_finding_id,
                "choke_point_asset": path.choke_point_asset,
                "choke_point_rationale": path.choke_point_rationale,
                "composite_path_score": path.composite_path_score,
            },
            auto_submit_for_review=True,
        )


@api_router.get("/api/advisory/signoff/items")
async def get_signoff_items(
    state: Optional[ReviewState] = None,
    item_type: Optional[ItemType] = None
) -> Dict[str, Any]:
    """List all signoff items with optional lifecycle state and type filters."""
    _populate_default_signoff_items()
    records = dispatch_service.list_records(state=state, item_type=item_type)
    return {
        "total": len(records),
        "items": [r.model_dump() for r in records]
    }


@api_router.get("/api/advisory/signoff/audit-trail")
async def get_audit_trail(
    item_id: Optional[str] = Query(None, description="Filter audit events by item ID"),
    limit: int = Query(100, ge=1, le=1000)
) -> Dict[str, Any]:
    """Query cryptographic audit trail with real-time SHA-256 hash chain verification."""
    is_valid, err_msg = dispatch_service.verify_audit_log()
    events = dispatch_service.get_audit_trail(item_id=item_id, limit=limit)
    return {
        "integrity_verified": is_valid,
        "integrity_error": err_msg,
        "total_events": len(events),
        "events": [e.model_dump() for e in events]
    }


@api_router.get("/api/advisory/signoff/{item_id}", response_model=SignoffRecord)
async def get_signoff_item(item_id: str) -> SignoffRecord:
    """Retrieve detailed signoff record for a specific finding, cluster, or attack path."""
    _populate_default_signoff_items()
    rec = dispatch_service.get_record(item_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Signoff item '{item_id}' not found.")
    return rec


@api_router.post("/api/advisory/signoff/{item_id}/transition", response_model=SignoffRecord)
async def transition_signoff_item(item_id: str, req: TransitionRequest) -> SignoffRecord:
    """Transition review state (e.g. approve, reject, submit) and record human edit metrics."""
    _populate_default_signoff_items()
    try:
        rec = dispatch_service.transition_record(item_id=item_id, request=req)
        return rec
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Signoff item '{item_id}' not found.")
    except StateTransitionError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to transition signoff item '{item_id}': {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Transition failed: {str(e)}")


@api_router.post("/api/advisory/dispatch", response_model=DispatchReceipt)
async def dispatch_signoff_item(req: DispatchRequest) -> DispatchReceipt:
    """Dispatch an approved sign-off item to Jira, GitHub, or ServiceNow."""
    _populate_default_signoff_items()
    try:
        receipt = dispatch_service.dispatch_record(req)
        return receipt
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Signoff item '{req.item_id}' not found.")
    except StateTransitionError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Dispatch failed for item '{req.item_id}': {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Dispatch failed: {str(e)}")


# ==============================================================================
# Milestone 6: Supervised False-Positive Classifier & Posture Drift Analytics
# ==============================================================================
class FPPredictRequest(BaseModel):
    """Optional filter payload for batch FP prediction."""

    finding_ids: Optional[List[str]] = None


class FPTrainRequest(BaseModel):
    """Optional training mode payload for supervised FP model fitting."""

    use_public_dataset: bool = False


class SnapshotCreateRequest(BaseModel):
    """Optional label payload for capturing a posture snapshot."""

    label: Optional[str] = None


@api_router.get("/api/analytics/fp-classifier/status", response_model=ClassifierStatus)
async def get_fp_classifier_status() -> ClassifierStatus:
    """Return current FP classifier version, cold-start status, metrics, and top weights."""
    return analytics_pipeline.classifier_status()


@api_router.post("/api/analytics/fp-classifier/train", response_model=ClassifierMetrics)
async def train_fp_classifier(
    req: Optional[FPTrainRequest] = Body(None),
) -> ClassifierMetrics:
    """Train the supervised false-positive classifier from Milestone 5 sign-off history and optional public datasets."""
    _populate_default_signoff_items()
    records = dispatch_service.list_records()
    use_public = bool(req.use_public_dataset) if req else False
    try:
        return await asyncio.to_thread(
            analytics_pipeline.train_classifier,
            signoff_records=records,
            findings_by_id=dict(state),
            use_public_dataset=use_public,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@api_router.post("/api/analytics/fp-classifier/predict", response_model=Dict[str, Any])
async def predict_false_positives(
    req: Optional[FPPredictRequest] = Body(None),
) -> Dict[str, Any]:
    """Predict false-positive probabilities and feature explanations for active findings."""
    target_items = list(state.values())
    if req and req.finding_ids:
        wanted = {fid.upper() for fid in req.finding_ids}
        target_items = [item for item in target_items if item.finding.id.upper() in wanted]

    records = dispatch_service.list_records()
    predictions: List[FalsePositivePrediction] = analytics_pipeline.predict_false_positives(
        items=target_items,
        signoff_records=records,
    )
    return {
        "total": len(predictions),
        "likely_false_positive_count": sum(
            1 for p in predictions if p.predicted_label == "LIKELY_FALSE_POSITIVE"
        ),
        "predictions": [p.model_dump() for p in predictions],
    }


@api_router.post("/api/analytics/posture-drift/snapshot", response_model=DriftSnapshot)
async def capture_posture_snapshot(
    req: Optional[SnapshotCreateRequest] = Body(None),
) -> DriftSnapshot:
    """Capture and persist a timestamped posture snapshot of current active findings."""
    cluster_cnt = len(correlation_clusters)
    label = req.label if req else None
    return analytics_pipeline.capture_snapshot(
        items=list(state.values()),
        cluster_count=cluster_cnt,
        label=label,
    )


@api_router.get("/api/analytics/posture-drift/snapshots", response_model=Dict[str, Any])
async def list_posture_snapshots() -> Dict[str, Any]:
    """List recorded release posture snapshots chronologically."""
    snaps = analytics_pipeline.drift_tracker.list_snapshots()
    return {
        "total": len(snaps),
        "snapshots": [s.model_dump() for s in snaps],
    }


@api_router.get("/api/analytics/posture-drift", response_model=PostureDriftReport)
async def get_posture_drift(
    baseline_id: Optional[str] = Query(None, description="Optional baseline snapshot ID"),
    current_id: Optional[str] = Query(None, description="Optional target snapshot ID"),
) -> PostureDriftReport:
    """Compute posture drift deltas, MTTR by Priority, and noise-suppression savings."""
    _populate_default_signoff_items()
    try:
        return analytics_pipeline.compute_posture_drift(
            current_items=list(state.values()),
            cluster_count=len(correlation_clusters),
            signoff_records=dispatch_service.list_records(),
            baseline_id=baseline_id,
            current_id=current_id,
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


# Grounding & Schema Endpoints
@api_router.post("/api/grounding/evaluate", response_model=GroundingEvaluationResult)
async def evaluate_grounding(req: GroundingEvaluationRequest) -> GroundingEvaluationResult:
    """Perform deterministic security grounding and hallucination evaluation."""
    try:
        res = grounding_evaluator.evaluate_response(
            analysis=req.analysis,
            context=req.context,
            model_name=req.model_name
        )
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Grounding evaluation failed: {str(e)}")

@api_router.get("/api/schema/security-engine")
async def get_schema_security_engine() -> Dict[str, Any]:
    """Return formal JSON Schema for SecurityContextPayload."""
    return get_security_context_json_schema()

@api_router.get("/api/schema/grounded-response")
async def get_schema_grounded_response() -> Dict[str, Any]:
    """Return formal JSON Schema for GroundedAIResponse."""
    return get_grounded_response_json_schema()

# Benchmark Endpoints
@api_router.get("/api/benchmark/models")
async def get_benchmark_models() -> Dict[str, Any]:
    """List available local Ollama models for benchmarking."""
    models = benchmark_runner.discover_ollama_models()
    return {
        "ollama_host": benchmark_runner.ollama_host,
        "models": models,
        "default_model": os.getenv("OLLAMA_MODEL", "hermes3:3b")
    }

@api_router.post("/api/benchmark/run", response_model=List[ModelBenchmarkResult])
async def run_benchmark(
    models: Optional[List[str]] = Body(None),
    suite: str = Query("all", enum=["all", "hallucination", "adversarial"])
) -> List[ModelBenchmarkResult]:
    """Run cybersecurity benchmark on specified models or all discovered Ollama models."""
    default_m = os.getenv("OLLAMA_MODEL", "hermes3:3b")
    target_models = models or benchmark_runner.discover_ollama_models() or [default_m]

    results = []
    for model in target_models:
        res = await benchmark_runner.run_benchmark_for_model(model=model, suite_name=suite)
        results.append(res)
    return results

@api_router.get("/api/report", response_model=BatchReport)
async def get_report() -> BatchReport:
    """Compile and return current aggregate security report."""
    return runner.compile_report(list(state.values()))

@api_router.get("/api/export/json")
async def export_json() -> Response:
    """Download structured JSON batch report."""
    report = runner.compile_report(list(state.values()))
    content = json.dumps(report.model_dump(mode="json"), indent=2)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=security_ai_report.json"}
    )

@api_router.get("/api/export/markdown")
async def export_markdown() -> Response:
    """Download markdown batch report."""
    report = runner.compile_report(list(state.values()))
    md = runner.export_markdown(report)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": "attachment; filename=security_ai_report.md"}
    )

@api_router.get("/api/export/html")
async def export_html() -> Response:
    """Download standalone HTML executive dashboard report."""
    report = runner.compile_report(list(state.values()))
    html = runner.export_html(report)
    return Response(
        content=html,
        media_type="text/html",
        headers={"Content-Disposition": "attachment; filename=security_ai_report.html"}
    )

@api_router.get("/api/logs")
async def get_logs(limit: int = Query(100, ge=1, le=2000)) -> Dict[str, Any]:
    """Retrieve the latest bounded server log lines without loading the entire file into memory."""
    if not os.path.exists(LOG_FILE):
        return {"logs": ["No logs recorded yet."]}
    tail: deque[str] = deque(maxlen=limit)
    total_lines = 0
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
        for total_lines, line in enumerate(f, 1):
            tail.append(line.strip())
    return {"log_file": LOG_FILE, "total_lines": total_lines, "logs": list(tail)}


app.include_router(auth_router)
app.include_router(api_router)

# Mount static directory for Frontend Dashboard
if os.path.exists(STATIC_PATH):
    app.mount("/", StaticFiles(directory=STATIC_PATH, html=True), name="static")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    host = os.getenv("HOST", "0.0.0.0")
    uvicorn.run("api.server:app", host=host, port=port, reload=False, app_dir=PROJECT_ROOT)
