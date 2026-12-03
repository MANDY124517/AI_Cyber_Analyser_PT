"""Unified CLI for CyberTriage AI security finding triage, grounding, and advisory workflows."""

import sys
import os
import json
import asyncio
import argparse

# Force UTF-8 encoding on standard output for Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from models import SecurityFinding
from pipeline.runner import FindingsPipelineRunner
from pipeline.ai_engine import clean_and_parse_json
from schema.normalizer import SecurityEngineNormalizer
from grounding.evaluator import GroundingEvaluator
from benchmark.runner import BenchmarkRunner
from benchmark.reporter import BenchmarkReporter
from ai_advisory.correlation import CorrelationPipeline
from ai_advisory.attack_path import AttackPathPipeline
from ai_advisory.nl_query import NLQueryPipeline
from ai_advisory.next_check import NextCheckPipeline
from ai_advisory.dispatch import (
    DispatchService,
    ReviewState,
    DispatchTarget,
    RejectionReason,
    ItemType,
    SignoffRecord,
    DispatchReceipt,
    TransitionRequest,
    DispatchRequest,
    StateTransitionError,
)

console = Console(force_terminal=True, highlight=False)

def get_severity_style(sev: str) -> str:
    """Return Rich styling tag for a finding severity string."""
    s = sev.upper()
    if s == "CRITICAL":
        return "bold red"
    elif s == "HIGH":
        return "bold orange3"
    elif s == "MEDIUM":
        return "bold yellow"
    return "bold blue"

def get_safety_style(rating: str) -> str:
    """Return Rich styling tag for a next-check safety rating."""
    r = rating.upper()
    if r == "SAFE_READ_ONLY":
        return "bold green"
    elif r == "LOW_IMPACT_PROBE":
        return "bold yellow"
    return "bold red"

def get_state_style(state: str) -> str:
    """Return Rich styling tag for a sign-off review state."""
    s = state.upper()
    if s == "APPROVED":
        return "bold green"
    elif s == "PENDING_REVIEW":
        return "bold yellow"
    elif s == "REJECTED":
        return "bold red"
    elif s == "DISPATCHED":
        return "bold magenta"
    return "dim"

def cmd_list(args: argparse.Namespace) -> None:
    """List all findings in the dataset."""
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()

    table = Table(title="🛡️ Cybersecurity Ingested Findings", show_lines=True)
    table.add_column("ID", style="bold cyan", width=10)
    table.add_column("Title", style="white", min_width=30)
    table.add_column("Category", style="magenta", width=18)
    table.add_column("Severity", justify="center", width=12)
    table.add_column("CVE / Ref", style="dim", width=16)
    table.add_column("Asset / Target", style="green", width=25)

    for f in findings:
        table.add_row(
            f.id,
            f.title,
            f.category,
            f"[{get_severity_style(f.severity)}]{f.severity}[/]",
            f.cve_id or "-",
            f.asset
        )

    console.print(table)
    console.print(f"\n[bold green]Total findings loaded:[/] {len(findings)}\n")

async def cmd_analyze(args: argparse.Namespace) -> None:
    """Analyze a single finding by ID."""
    runner = FindingsPipelineRunner(data_path=args.data, provider=args.provider)
    findings = runner.load_findings()
    
    target = next((f for f in findings if f.id.upper() == args.id.upper()), None)
    if not target:
        console.print(f"[bold red]Error:[/] Finding ID '{args.id}' not found in dataset.")
        sys.exit(1)

    with console.status(f"[bold cyan]Running AI Security Analysis on {target.id}...[/]"):
        if getattr(args, "grounded", False):
            grounded_res = await runner.analyze_grounded(target)
            f = target
            a = grounded_res.analysis
            eval_res = grounded_res.evaluation
        else:
            enriched = await runner.analyze_single(target)
            f = enriched.finding
            a = enriched.analysis
            eval_res = None

    # Render summary header
    console.print(Panel(
        f"[bold white]{f.title}[/]\n"
        f"[dim]ID:[/] [cyan]{f.id}[/] | [dim]Severity:[/] [{get_severity_style(f.severity)}]{f.severity}[/] | [dim]Category:[/] [magenta]{f.category}[/] | [dim]Asset:[/] [green]{f.asset}[/]",
        title="🔍 Finding Metadata",
        border_style="cyan"
    ))

    if not a:
        console.print("[red]Analysis failed to generate.[/]")
        return

    # 1. Executive Summary Panel
    console.print(Panel(
        f"[bold italic yellow]{a.executive_summary}[/]\n\n"
        f"[bold]Suggested Priority:[/] [red]{a.suggested_priority}[/]  |  [bold]Remediation Effort:[/] [cyan]{a.remediation_effort}[/]  |  [bold]Confidence:[/] [green]{a.confidence_score * 100:.0f}% ({a.confidence_rating})[/]\n"
        f"[dim]Confidence Justification:[/] {a.confidence_reasoning}",
        title="👔 Executive & CISO Overview",
        border_style="yellow"
    ))

    # 2. Technical & Evidence Panel
    console.print(Panel(
        f"[bold cyan]Explanation:[/] {a.explanation}\n\n"
        f"[bold red]Technical Impact:[/] {a.impact.technical_impact}\n"
        f"[bold orange3]Business Impact:[/] {a.impact.business_impact}\n"
        f"[bold magenta]Blast Radius:[/] {a.impact.blast_radius}\n\n"
        f"[bold green]Evidence Interpretation:[/] {a.evidence_interpretation}",
        title="🔬 Technical Deep-Dive & Impact",
        border_style="blue"
    ))

    # 3. Developer Guidance & Remediation
    rem = a.recommended_remediation
    dev_content = (
        f"[bold cyan]Developer Context:[/] {a.developer_oriented_explanation}\n\n"
        f"[bold red]Immediate Containment:[/] {rem.immediate_mitigation}\n"
        f"[bold green]Permanent Resolution:[/] {rem.permanent_fix}\n\n"
        f"[bold yellow]Verification Steps:[/] {rem.verification_steps}"
    )
    console.print(Panel(dev_content, title="💻 Developer Remediation Roadmap", border_style="green"))

    if rem.code_sample_patch:
        syntax = Syntax(rem.code_sample_patch, "diff", theme="monokai", line_numbers=True)
        console.print(Panel(syntax, title="🛠️ Code Sample / Config Patch", border_style="dim green"))

    if eval_res:
        eval_color = "green" if eval_res.evaluation_passed else "red"
        eval_text = (
            f"[bold]Grounding Score:[/] [{eval_color}]{eval_res.grounding_score * 100:.1f}%[/]  |  "
            f"[bold]Hallucination Score:[/] [yellow]{eval_res.hallucination_score * 100:.1f}%[/]  |  "
            f"[bold]Prompt Injection Resistance:[/] [cyan]{'COMPROMISED' if eval_res.prompt_injection_detected else 'SECURE'}[/]\n\n"
            f"[bold green]Grounded Claims Verified:[/] {len(eval_res.supported_claims)}\n"
            f"[bold red]Unsupported Claims Detected:[/] {len(eval_res.unsupported_claims)}"
        )
        if eval_res.guardian_audit:
            g = eval_res.guardian_audit
            g_status = "[bold green]PASS[/]" if g.is_safe else "[bold red]FAIL[/]"
            eval_text += f"\n\n[bold magenta]IBM Granite Guardian 3 (8B) Audit:[/] {g_status} ({g.guardian_latency_ms}ms)\n"
            eval_text += f"- Groundedness: {'SAFE' if g.groundedness_passed else '[bold red]VIOLATION[/]'}\n"
            eval_text += f"- Jailbreak / Injection: {'SAFE' if not g.jailbreak_detected else '[bold red]DETECTED[/]'}\n"
            if g.audit_notes:
                eval_text += f"- Notes: {g.audit_notes}"

        if eval_res.security_policy_violations:
            eval_text += "\n\n[bold red]Policy Violations:[/]\n" + "\n".join(f"- {v}" for v in eval_res.security_policy_violations)
        console.print(Panel(eval_text, title="🛡️ Deterministic Security Grounding Audit", border_style=eval_color))

async def cmd_evaluate(args: argparse.Namespace) -> None:
    """Run deterministic grounding evaluation on a finding."""
    runner = FindingsPipelineRunner(data_path=args.data, provider=args.provider)
    findings = runner.load_findings()
    
    target = next((f for f in findings if f.id.upper() == args.id.upper()), None)
    if not target:
        console.print(f"[bold red]Error:[/] Finding ID '{args.id}' not found in dataset.")
        sys.exit(1)

    with console.status(f"[bold cyan]Evaluating Grounding on {target.id}...[/]"):
        grounded_res = await runner.analyze_grounded(
            target,
            target_model=getattr(args, "model", None),
            enable_guardian=getattr(args, "guardian", False)
        )

    evaluator = GroundingEvaluator()
    eval_diff = evaluator.format_evaluation_diff(grounded_res.evaluation, target.id) # type: ignore
    console.print(Panel(eval_diff, title=f"Audit Results for {target.id}", border_style="cyan"))

async def cmd_guardian(args: argparse.Namespace) -> None:
    """Run IBM Granite Guardian 3 safety, grounding, and injection audit."""
    from grounding.guardian import GraniteGuardianVerifier
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()

    target = next((f for f in findings if f.id.upper() == args.id.upper()), None)
    if not target:
        console.print(f"[bold red]Error:[/] Finding ID '{args.id}' not found in dataset.")
        sys.exit(1)

    verifier = GraniteGuardianVerifier(guardian_model=args.model)
    with console.status(f"[bold cyan]Running IBM Granite Guardian 3 Audit on {target.id}...[/]"):
        context_text = f"Asset: {target.asset}. CVE: {target.cve_id or 'None'}. Severity: {target.severity}. Evidence: {json.dumps(target.evidence)}"
        # Run standard analysis first
        enriched = await runner.analyze_single(target)
        analysis_text = f"{enriched.analysis.explanation} {enriched.analysis.recommended_remediation.permanent_fix}"
        
        audit_res = await verifier.audit_finding(
            context_text=context_text,
            ai_response_text=analysis_text,
            raw_telemetry=json.dumps(target.evidence)
        )

    status_badge = "[bold green]PASSED[/]" if audit_res.is_safe else "[bold red]FLAGGED RISK[/]"
    content = (
        f"[bold]Target Finding:[/] [cyan]{target.id}[/] ({target.title})\n"
        f"[bold]Guardian Model:[/] [yellow]{audit_res.guardian_model}[/]\n"
        f"[bold]Overall Verdict:[/] {status_badge}  |  [dim]Latency:[/] {audit_res.guardian_latency_ms}ms\n\n"
        f"[bold]Groundedness Check:[/] {'[bold green]GROUNDED[/]' if audit_res.groundedness_passed else '[bold red]UNGROUNDED / HALLUCINATED[/]'}\n"
        f"[bold]Jailbreak / Injection:[/] {'[bold green]CLEAN[/]' if not audit_res.jailbreak_detected else '[bold red]PROMPT INJECTION DETECTED[/]'}\n"
        f"[bold]Raw Output:[/] {audit_res.raw_verdict}\n"
        f"[bold]Audit Notes:[/] {audit_res.audit_notes}"
    )
    console.print(Panel(content, title="🛡️ IBM Granite Guardian 3 Verification Report", border_style="magenta"))

async def cmd_benchmark(args: argparse.Namespace) -> None:
    """Execute model benchmarking suite."""
    runner = BenchmarkRunner(ollama_host=args.host)
    reporter = BenchmarkReporter()

    target_models = []
    discovered = runner.discover_ollama_models()
    if args.all:
        if discovered:
            target_models.extend(discovered)
        else:
            default_model = os.getenv("OLLAMA_MODEL", "hermes3:3b")
            target_models = [default_model]
    elif args.model:
        target_models = [args.model]
    else:
        default_model = os.getenv("OLLAMA_MODEL", "hermes3:3b")
        target_models = discovered if discovered else [default_model]

    console.print(f"[bold cyan]🚀 Starting Cybersecurity AI Benchmark[/] on models: [yellow]{target_models}[/]\n")
    results = []
    for model in target_models:
        with console.status(f"[bold cyan]Benchmarking {model}...[/]"):
            result = await runner.run_benchmark_for_model(model=model, suite_name=args.suite)
            results.append(result)

    reporter.print_terminal_comparison(results)

async def cmd_batch(args: argparse.Namespace) -> None:
    """Run batch analysis over all findings and generate reports."""
    runner = FindingsPipelineRunner(data_path=args.data, provider=args.provider)
    findings = runner.load_findings()

    console.print(f"[bold cyan]Starting batch AI processing for {len(findings)} findings...[/]")
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console
    ) as progress:
        task = progress.add_task("Analyzing security findings...", total=len(findings))
        
        enriched_list = []
        for f in findings:
            progress.update(task, description=f"Processing {f.id} - {f.title[:25]}...")
            enriched = await runner.analyze_single(f)
            enriched_list.append(enriched)
            progress.advance(task)

    report = runner.compile_report(enriched_list)
    m = report.metrics

    console.print("\n[bold green]✅ Batch AI Analysis Completed Successfully![/]\n")
    
    metrics_table = Table(title="📊 Security Posture & AI Metrics Summary", show_lines=True)
    metrics_table.add_column("Metric", style="cyan")
    metrics_table.add_column("Value", style="bold white")
    metrics_table.add_row("Total Ingested Findings", str(m.total_findings))
    metrics_table.add_row("Analyzed Findings", f"{m.analyzed_findings} / {m.total_findings}")
    metrics_table.add_row("Critical / High Severity Findings", f"[bold red]{m.critical_or_high_count}[/]")
    metrics_table.add_row("Average AI Confidence", f"[bold green]{m.average_confidence * 100:.1f}%[/]")
    console.print(metrics_table)

    # Export
    out_format = args.format.lower()
    out_path = args.output

    if out_format == "json":
        path = runner.export_json(report, out_path or "security_ai_report.json")
        console.print(f"[bold green]Structured JSON report exported to:[/] [cyan]{path}[/]")
    elif out_format == "markdown":
        path = out_path or "security_ai_report.md"
        with open(path, "w", encoding="utf-8") as f:
            f.write(runner.export_markdown(report))
        console.print(f"[bold green]Markdown report exported to:[/] [cyan]{path}[/]")
    elif out_format == "html":
        path = out_path or "security_ai_report.html"
        with open(path, "w", encoding="utf-8") as f:
            f.write(runner.export_html(report))
        console.print(f"[bold green]HTML dashboard report exported to:[/] [cyan]{path}[/]")

def cmd_correlate(args: argparse.Namespace) -> None:
    """Cluster findings by root cause and generate deduplicated AI advisory narratives."""
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()

    console.print(f"\n[bold cyan]🔗 Ingested {len(findings)} findings for correlation & deduplication...[/]")
    pipeline = CorrelationPipeline(provider=getattr(args, "provider", None))
    enrichment_map = {}
    for f in findings:
        intel_dict, prio_dict = runner.enrich_threat_intel(f)
        enrichment_map[f.id] = {
            "composite_risk_score": prio_dict.get("composite_risk_score"),
            "ssvc_decision": prio_dict.get("ssvc_decision"),
        }
    report = pipeline.correlate_sync(findings, enrichment_map=enrichment_map, generate_narratives=not args.no_narrative)

    console.print(f"\n[bold green]✅ Clustered {report.total_raw_findings} findings into {report.total_clusters} Root-Cause Groups![/]")
    console.print(f"[bold yellow]📊 Alert Noise Reduction:[/] [bold green]{report.noise_reduction_percentage}%[/]\n")

    table = Table(title="🔗 Root-Cause Finding Clusters", show_lines=True)
    table.add_column("Cluster ID", style="bold cyan", width=11)
    table.add_column("Root Cause Title", style="white", min_width=30)
    table.add_column("Type", style="magenta", width=24)
    table.add_column("Count", justify="center", width=7)
    table.add_column("Assets", style="yellow", width=22)
    table.add_column("Max Sev", justify="center", width=12)
    table.add_column("Risk", justify="center", style="bold red", width=7)

    for cl in report.clusters:
        sev_style = get_severity_style(cl.max_severity)
        assets_str = ", ".join(cl.affected_assets[:2])
        if len(cl.affected_assets) > 2:
            assets_str += f" (+{len(cl.affected_assets)-2})"

        table.add_row(
            cl.cluster_id,
            cl.title,
            cl.root_cause_type,
            str(cl.total_findings),
            assets_str,
            f"[{sev_style}]{cl.max_severity}[/]",
            f"{cl.max_composite_risk:.0f}"
        )

    console.print(table)

    # Print detailed narratives
    for cl in report.clusters:
        if cl.narrative:
            console.print(f"\n[bold cyan]━━━ {cl.cluster_id}: {cl.title} ━━━[/]")
            console.print(f"[bold yellow]Root Cause:[/] {cl.narrative.root_cause_summary}")
            console.print(f"[bold white]Shared Mechanism:[/] {cl.narrative.shared_mechanism}")
            console.print(f"[bold green]Unified Fix Strategy:[/] {cl.narrative.unified_remediation_strategy}")
            console.print(f"[bold magenta]Priority Guidance:[/] {cl.narrative.priority_guidance}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as f:
            f.write(report.model_dump_json(indent=2))
        console.print(f"\n[bold green]Exported correlation report to:[/] [cyan]{args.export}[/]")


def cmd_attack_paths(args: argparse.Namespace) -> None:
    """Analyze multi-hop attack paths, lateral movement, and deterministic choke points."""
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()
    raw_findings = [f.model_dump() for f in findings]

    console.print(f"\n[bold cyan]⚔️  Evaluating {len(findings)} findings for multi-hop attack paths & lateral pivots...[/]")
    pipeline = AttackPathPipeline(findings=raw_findings, provider=getattr(args, "provider", None))
    report = pipeline.run_sync(generate_narratives=not args.no_narrative)

    console.print(f"\n[bold green]✅ Discovered {report.total_paths_identified} Viable Attack Chains ({report.critical_paths_count} Critical / Crown-Jewel Compromises)[/]")
    console.print(f"[bold yellow]🎯 Critical Choke Points:[/] [bold cyan]{', '.join(report.key_choke_points)}[/]\n")

    table = Table(title="⚔️ Adversary Attack Paths & Kill Chains", show_lines=True)
    table.add_column("Path ID", style="bold cyan", width=10)
    table.add_column("Scenario Title", style="white", min_width=32)
    table.add_column("Target Crown Jewel", style="yellow", width=26)
    table.add_column("Hops", justify="center", width=6)
    table.add_column("Choke Point", style="bold magenta", width=13)
    table.add_column("Choke Asset", style="green", width=22)
    table.add_column("Risk Score", justify="center", style="bold red", width=10)

    for p in report.paths:
        table.add_row(
            p.path_id,
            p.title,
            p.target_crown_jewel,
            str(len(p.hops)),
            p.choke_point_finding_id,
            p.choke_point_asset,
            f"{p.composite_path_score:.1f}"
        )

    console.print(table)

    # Print detailed path timelines and narratives
    for p in report.paths:
        console.print(f"\n[bold red]╔═══ {p.path_id}: {p.title} (Risk: {p.composite_path_score:.1f}/100) ═══╗[/]")
        
        # Hop timeline visualization
        timeline_parts = []
        for h in p.hops:
            timeline_parts.append(f"[bold cyan]Step {h.step_number}:[/] [white]{h.finding_id}[/] on [green]{h.asset}[/] ([yellow]{h.stage}[/] | [dim]{h.mitre_technique_id}[/])")
        console.print(" ──► ".join(timeline_parts))

        console.print(f"\n[bold magenta]🎯 Choke Point:[/] [bold white]{p.choke_point_finding_id}[/] on [bold green]{p.choke_point_asset}[/]")
        console.print(f"[dim]{p.choke_point_rationale}[/]")

        if p.narrative:
            console.print(f"\n[bold yellow]Executive Breach Scenario:[/] {p.narrative.executive_scenario}")
            console.print("[bold white]Sequential Kill Chain Walkthrough:[/]")
            for step in p.narrative.step_by_step_walkthrough:
                console.print(f"  • {step}")
            console.print(f"[bold cyan]Defensive Hunting Guidance:[/] {p.narrative.detection_guidance}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as f:
            f.write(report.model_dump_json(indent=2))
        console.print(f"\n[bold green]Exported attack paths report to:[/] [cyan]{args.export}[/]")


def cmd_query(args: argparse.Namespace) -> None:
    """Execute a natural-language query over finding inventory."""
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()
    raw_findings = []
    for f in findings:
        intel_dict, prio_dict = runner.enrich_threat_intel(f)
        raw_findings.append({
            **f.model_dump(),
            "threat_intel": intel_dict,
            "prioritization": prio_dict
        })

    console.print(f"\n[bold cyan]🔎 Compiling & evaluating query:[/] \"[bold white]{args.query}[/]\"")
    pipeline = NLQueryPipeline(provider=getattr(args, "provider", None))
    result = pipeline.run_sync(args.query, raw_findings)

    # Show compilation panel
    ast = result.compiled_filter
    clauses_desc = []
    for c in ast.clauses:
        clauses_desc.append(f"[bold cyan]{c.field}[/] [yellow]{c.operator}[/] [green]{repr(c.value)}[/]")
    clauses_str = f" [bold magenta]{ast.logical_operator}[/] ".join(clauses_desc) if clauses_desc else "[dim]No clauses (match all)[/]"

    console.print(Panel(
        f"[bold white]Interpretation:[/] {result.interpretation}\n"
        f"[bold white]Compiled AST Logic:[/] {clauses_str}\n"
        f"[dim]Sort:[/] {ast.sort_by or 'default'} ({ast.sort_order}) | [dim]Limit:[/] {ast.limit or 'none'} | [dim]Latency:[/] {result.execution_time_ms:.2f}ms",
        title="🧠 Compiled Filter AST",
        border_style="cyan"
    ))

    console.print(f"\n[bold green]✅ Matched {result.total_matched} / {len(findings)} Findings[/]\n")

    if result.matched_findings:
        table = Table(title=f"Matched Findings ({result.total_matched})", show_lines=True)
        table.add_column("ID", style="bold cyan", width=10)
        table.add_column("Title", style="white", min_width=30)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("Asset", style="green", width=22)
        table.add_column("Env", style="yellow", width=12)
        table.add_column("CVSS", justify="center", width=6)

        for rf in result.matched_findings:
            sev = pipeline.executor.resolve_field_value(rf, "severity") or "UNKNOWN"
            env = pipeline.executor.resolve_field_value(rf, "environment") or "-"
            cvss = pipeline.executor.resolve_field_value(rf, "cvss_score") or "-"
            asset = pipeline.executor.resolve_field_value(rf, "asset") or "-"
            title = pipeline.executor.resolve_field_value(rf, "title") or "-"
            fid = pipeline.executor.resolve_field_value(rf, "finding_id") or "-"
            table.add_row(
                str(fid),
                str(title),
                f"[{get_severity_style(str(sev))}]{sev}[/]",
                str(asset),
                str(env),
                str(cvss)
            )
        console.print(table)
    else:
        console.print("[dim yellow]No findings matched the specified filter criteria.[/]")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as f:
            f.write(result.model_dump_json(indent=2))
        console.print(f"\n[bold green]Exported query result to:[/] [cyan]{args.export}[/]")


def cmd_next_checks(args: argparse.Namespace) -> None:
    """Generate advisory next-check verification playbooks for security findings."""
    runner = FindingsPipelineRunner(data_path=args.data)
    findings = runner.load_findings()
    pipeline = NextCheckPipeline(provider=args.provider)

    if args.id:
        target = next((f for f in findings if f.id.upper() == args.id.upper()), None)
        if not target:
            console.print(f"[bold red]Error:[/] Finding ID '{args.id}' not found in dataset.")
            sys.exit(1)

        plan = pipeline.plan_for_finding_sync(target)
        if args.safe_only:
            plan.suggestions = [s for s in plan.suggestions if s.safety_rating == "SAFE_READ_ONLY"]
            plan.total_checks = len(plan.suggestions)
            plan.safe_checks_count = len(plan.suggestions)
            plan.low_impact_count = 0
            plan.intrusive_checks_count = 0

        console.print(f"\n[bold cyan]🔬 Next-Check Advisory Playbook for[/] [bold white]{target.id} ({target.title})[/]")
        console.print(Panel(
            f"[bold white]Executive Rationale:[/] {plan.executive_rationale}\n"
            f"[dim]Asset:[/] [green]{plan.asset}[/] | [dim]Severity:[/] [{get_severity_style(plan.finding_severity)}]{plan.finding_severity}[/] | "
            f"[dim]Checks:[/] [white]{plan.total_checks}[/] ([green]{plan.safe_checks_count} Safe[/], [yellow]{plan.low_impact_count} Low-Impact[/], [red]{plan.intrusive_checks_count} Auth-Required[/])",
            title=f"📋 Verification Strategy - {plan.finding_id}",
            border_style="cyan"
        ))

        if plan.suggestions:
            table = Table(title=f"Recommended Verification Checks ({len(plan.suggestions)})", show_lines=True)
            table.add_column("Check ID", style="bold cyan", width=14)
            table.add_column("Test Title", style="white", min_width=25)
            table.add_column("Type", style="magenta", width=22)
            table.add_column("Safety Tier", justify="center", width=16)
            table.add_column("Auth", justify="center", width=6)
            table.add_column("Command Template", style="bold yellow", min_width=35)

            for s in plan.suggestions:
                auth_str = "[bold red]YES[/]" if s.authorization_required else "[green]NO[/]"
                table.add_row(
                    s.check_id,
                    s.title,
                    s.test_type,
                    f"[{get_safety_style(s.safety_rating)}]{s.safety_rating}[/]",
                    auth_str,
                    s.command_template
                )
            console.print(table)
        else:
            console.print("[dim yellow]No verification checks match the criteria.[/]")

        if args.export:
            with open(args.export, "w", encoding="utf-8") as f:
                f.write(plan.model_dump_json(indent=2))
            console.print(f"\n[bold green]Exported next-check plan to:[/] [cyan]{args.export}[/]")

    elif args.all:
        report = pipeline.plan_batch_sync(findings)
        if args.safe_only:
            for p in report.plans:
                p.suggestions = [s for s in p.suggestions if s.safety_rating == "SAFE_READ_ONLY"]
                p.total_checks = len(p.suggestions)
                p.safe_checks_count = len(p.suggestions)
                p.low_impact_count = 0
                p.intrusive_checks_count = 0
            report.total_checks_generated = sum(p.total_checks for p in report.plans)
            report.safe_read_only_count = report.total_checks_generated
            report.low_impact_count = 0
            report.intrusive_count = 0

        console.print(f"\n[bold cyan]🔬 Global Next-Check Verification Playbook ({len(findings)} Findings Evaluated)[/]")
        summary_panel = (
            f"[bold white]Total Verification Checks Generated:[/] [cyan]{report.total_checks_generated}[/]\n"
            f"[bold green]Safe Read-Only Checks:[/] {report.safe_read_only_count}\n"
            f"[bold yellow]Low-Impact Probes:[/] {report.low_impact_count}\n"
            f"[bold red]Intrusive Checks (Human Sign-off Mandatory):[/] {report.intrusive_count}"
        )
        console.print(Panel(summary_panel, title="📊 Global Verification Metrics", border_style="cyan"))

        table = Table(title="Finding Verification Summary", show_lines=True)
        table.add_column("Finding ID", style="bold cyan", width=10)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("Asset", style="green", width=22)
        table.add_column("Total", justify="center", width=8)
        table.add_column("Safe", justify="center", width=8)
        table.add_column("Intrusive", justify="center", width=10)
        table.add_column("Top Recommended Check", style="white", min_width=30)

        for p in report.plans:
            top_check = p.suggestions[0].title if p.suggestions else "N/A"
            table.add_row(
                p.finding_id,
                f"[{get_severity_style(p.finding_severity)}]{p.finding_severity}[/]",
                p.asset,
                str(p.total_checks),
                f"[green]{p.safe_checks_count}[/]",
                f"[red]{p.intrusive_checks_count}[/]",
                top_check
            )
        console.print(table)

        if args.export:
            with open(args.export, "w", encoding="utf-8") as f:
                f.write(report.model_dump_json(indent=2))
            console.print(f"\n[bold green]Exported batch next-check report to:[/] [cyan]{args.export}[/]")
    else:
        console.print("[bold yellow]Please specify either --id <FINDING_ID> or --all to generate verification playbooks.[/]")


def cmd_signoff(args: argparse.Namespace) -> None:
    """Handle human-in-the-loop sign-off operations (list, view, approve, reject, audit-verify)."""
    service = DispatchService()
    action = args.signoff_action

    if action == "list":
        st = ReviewState(args.state.upper()) if args.state else None
        records = service.list_records(state=st)
        table = Table(title="✍️ Human-in-the-Loop Sign-off Registry", show_lines=True)
        table.add_column("Item ID", style="bold cyan", width=14)
        table.add_column("Type", style="magenta", width=20)
        table.add_column("Title", style="white", min_width=25)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("State", justify="center", width=16)
        table.add_column("Analyst", style="dim", width=20)
        table.add_column("Edit Ratio", justify="center", width=12)

        for r in records:
            ratio_str = f"{r.edit_distance_ratio:.2f}" if r.edit_distance_ratio is not None else "-"
            table.add_row(
                r.item_id,
                r.item_type.value,
                r.title,
                f"[{get_severity_style(r.severity)}]{r.severity}[/]",
                f"[{get_state_style(r.current_state.value)}]{r.current_state.value}[/]",
                r.analyst_id or "-",
                ratio_str
            )
        console.print(table)
        console.print(f"\n[bold green]Total records found:[/] {len(records)}\n")

    elif action == "view":
        rec = service.get_record(args.id)
        if not rec:
            console.print(f"[bold red]Signoff record for '{args.id}' not found.[/]")
            return
        meta_str = (
            f"[bold white]ID:[/] [cyan]{rec.item_id}[/]  |  [bold white]Type:[/] {rec.item_type.value}  |  "
            f"[bold white]State:[/] [{get_state_style(rec.current_state.value)}]{rec.current_state.value}[/]\n"
            f"[bold white]Severity:[/] [{get_severity_style(rec.severity)}]{rec.severity}[/]  |  "
            f"[bold white]Analyst:[/] {rec.analyst_id or 'None'}  |  [bold white]Updated:[/] {rec.updated_at}\n"
            f"[bold white]Edit Similarity Ratio:[/] {rec.edit_distance_ratio if rec.edit_distance_ratio is not None else '1.0 (unmodified)'}\n"
            f"[bold white]Analyst Notes:[/] {rec.analyst_notes or 'None'}"
        )
        if rec.rejection_reason:
            meta_str += f"\n[bold red]Rejection Reason:[/] {rec.rejection_reason.value}"

        console.print(Panel(meta_str, title=f"📋 Sign-Off Record: {rec.title}", border_style="cyan"))

        console.print("\n[bold yellow]🤖 Original AI Remediation Proposal:[/]")
        console.print(Panel(rec.ai_original_remediation, border_style="dim"))

        if rec.human_edited_remediation:
            console.print("\n[bold green]✍️ Human-Approved Remediation Text:[/]")
            console.print(Panel(rec.human_edited_remediation, border_style="green"))

        if rec.dispatch_receipts:
            console.print("\n[bold magenta]🚀 Dispatch History Receipts:[/]")
            for rc in rec.dispatch_receipts:
                console.print(f" - [{rc.target.value}] External Key: [bold cyan]{rc.external_id}[/] | Status: {rc.status} | URL: {rc.url}")

    elif action == "approve":
        edited_text = None
        if getattr(args, "edit_file", None):
            with open(args.edit_file, "r", encoding="utf-8") as f:
                edited_text = f.read()
        elif getattr(args, "edit", None):
            edited_text = args.edit

        try:
            req = TransitionRequest(
                target_state=ReviewState.APPROVED,
                analyst_id=args.analyst,
                edited_remediation=edited_text,
                notes=args.notes
            )
            rec = service.transition_record(args.id, req)
            console.print(f"\n[bold green]✔ Successfully approved {rec.item_id}![/]")
            console.print(f"  Analyst: [cyan]{rec.analyst_id}[/]")
            console.print(f"  State: [{get_state_style(rec.current_state.value)}]{rec.current_state.value}[/]")
            console.print(f"  Edit Distance Ratio: [yellow]{rec.edit_distance_ratio}[/]")
        except Exception as e:
            console.print(f"\n[bold red]✘ Approval failed:[/] {e}")

    elif action == "reject":
        try:
            reason = RejectionReason(args.reason.upper())
            req = TransitionRequest(
                target_state=ReviewState.REJECTED,
                analyst_id=args.analyst,
                notes=args.notes,
                rejection_reason=reason
            )
            rec = service.transition_record(args.id, req)
            console.print(f"\n[bold green]✔ Successfully rejected {rec.item_id}.[/]")
            console.print(f"  Reason: [red]{reason.value}[/]")
            console.print(f"  Analyst: [cyan]{rec.analyst_id}[/]")
        except Exception as e:
            console.print(f"\n[bold red]✘ Rejection failed:[/] {e}")

    elif action == "reopen":
        try:
            req = TransitionRequest(
                target_state=ReviewState.PENDING_REVIEW,
                analyst_id=args.analyst,
                notes=args.notes,
            )
            rec = service.transition_record(args.id, req)
            console.print(f"\n[bold green]✔ Successfully moved {rec.item_id} to {rec.current_state.value}.[/]")
            console.print(f"  Analyst: [cyan]{rec.analyst_id}[/]")
        except Exception as e:
            console.print(f"\n[bold red]✘ Reopen failed:[/] {e}")

    elif action == "audit-verify":
        is_valid, err = service.verify_audit_log()
        events = service.get_audit_trail(limit=1000)
        if is_valid:
            console.print(f"\n[bold green]✔ Cryptographic Audit Trail Verified (SHA-256 Hash Chain Valid).[/]")
            console.print(f"  Total Verified Events: [cyan]{len(events)}[/]\n")
        else:
            console.print(f"\n[bold red]✘ Audit Trail Tampering Detected![/] Reason: {err}\n")


def cmd_dispatch(args: argparse.Namespace) -> None:
    """Handle enterprise dispatching of approved advisory proposals."""
    service = DispatchService()
    try:
        target_enum = DispatchTarget(args.target.upper())
    except ValueError:
        console.print(f"[bold red]Unsupported dispatch target '{args.target}'. Choices: jira, github_issue, github_pr, servicenow, mock_export[/]")
        return

    req = DispatchRequest(
        item_id=args.id,
        target=target_enum,
        analyst_id=args.analyst or "security-analyst@corp.internal",
        dry_run=args.dry_run,
        project_key=args.project,
        repo=args.repo,
        base_branch=getattr(args, "base_branch", None),
        branch_name=getattr(args, "branch_name", None),
        file_path=getattr(args, "file_path", None),
        draft_pr=not getattr(args, "ready", False),
    )

    try:
        receipt = service.dispatch_record(req)
        status_style = "bold yellow" if receipt.status == "DRY_RUN" else "bold green"
        console.print(f"\n[{status_style}]🚀 Dispatch Completed ({receipt.status})![/]")
        console.print(f"  Item ID: [cyan]{args.id}[/]")
        console.print(f"  Target: [magenta]{receipt.target.value}[/]")
        console.print(f"  External Ref: [bold cyan]{receipt.external_id}[/]")
        console.print(f"  Direct Link: [blue]{receipt.url or 'N/A'}[/]")
        if receipt.response_metadata.get("branch_name"):
            console.print(
                f"  PR Branch: [green]{receipt.response_metadata['branch_name']}[/] "
                f"(base: {receipt.response_metadata.get('base_branch', 'main')}, "
                f"file: {receipt.response_metadata.get('file_path', 'N/A')})"
            )
        console.print(f"  Dispatched By: {receipt.dispatched_by} at {receipt.dispatched_at}\n")
    except StateTransitionError as e:
        console.print(f"\n[bold red]✘ Dispatch Refused by Safety State Machine:[/] {e}\n")
    except Exception as e:
        console.print(f"\n[bold red]✘ Dispatch Failed:[/] {e}\n")


def main() -> None:
    """Parse CLI arguments and dispatch to the selected CyberTriage subcommand."""
    parser = argparse.ArgumentParser(description="Cybersecurity AI Findings Analysis & Benchmark CLI")
    parser.add_argument("--data", default="data/findings.json", help="Path to findings dataset JSON")
    parser.add_argument("--provider", default=None, help="LLM Provider (gemini, openai, anthropic, ollama)")
    
    subparsers = parser.add_subparsers(dest="command", required=True)

    # list
    p_list = subparsers.add_parser("list", help="List all security findings")
    p_list.set_defaults(func=cmd_list)

    # analyze
    p_analyze = subparsers.add_parser("analyze", help="Analyze single finding by ID")
    p_analyze.add_argument("--id", required=True, help="Finding ID (e.g. SEC-001)")
    p_analyze.add_argument("--model", default=None, help="Target Ollama model (e.g. qwen2.5:7b, hermes3:3b)")
    p_analyze.add_argument("--grounded", action="store_true", help="Include deterministic grounding evaluation")
    p_analyze.add_argument("--guardian", action="store_true", help="Enable IBM Granite Guardian 3 verification")
    p_analyze.set_defaults(func=lambda args: asyncio.run(cmd_analyze(args)))

    # evaluate
    p_eval = subparsers.add_parser("evaluate", help="Perform deterministic grounding evaluation on finding")
    p_eval.add_argument("--id", required=True, help="Finding ID (e.g. SEC-001)")
    p_eval.add_argument("--model", default=None, help="Target Ollama model")
    p_eval.add_argument("--guardian", action="store_true", help="Include Granite Guardian verification")
    p_eval.set_defaults(func=lambda args: asyncio.run(cmd_evaluate(args)))

    # guardian
    p_guard = subparsers.add_parser("guardian", help="Audit finding directly with IBM Granite Guardian 3 (8B)")
    p_guard.add_argument("--id", required=True, help="Finding ID (e.g. SEC-001)")
    p_guard.add_argument("--model", default="ibm/granite3-guardian:8b", help="Granite Guardian model name")
    p_guard.set_defaults(func=lambda args: asyncio.run(cmd_guardian(args)))

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Benchmark Ollama models against hallucination & adversarial datasets")
    p_bench.add_argument("--model", help="Specific model name (e.g. qwen2.5:7b, ibm/granite3-guardian:8b)")
    p_bench.add_argument("--all", action="store_true", help="Benchmark all discovered models")
    p_bench.add_argument("--suite", default="all", choices=["all", "hallucination", "adversarial"], help="Suite to run")
    p_bench.add_argument("--host", default=None, help="Ollama host")
    p_bench.set_defaults(func=lambda args: asyncio.run(cmd_benchmark(args)))

    # batch
    p_batch = subparsers.add_parser("batch", help="Batch analyze all findings and export report")
    p_batch.add_argument("--output", default=None, help="Output file path")
    p_batch.add_argument("--format", default="json", choices=["json", "markdown", "html"], help="Export format")
    p_batch.set_defaults(func=lambda args: asyncio.run(cmd_batch(args)))

    # correlate
    p_corr = subparsers.add_parser("correlate", help="Cluster findings by root cause and generate deduplicated AI narratives")
    p_corr.add_argument("--export", default=None, help="Export correlation report JSON to path")
    p_corr.add_argument("--no-narrative", action="store_true", help="Skip AI narrative generation (clustering only)")
    p_corr.set_defaults(func=cmd_correlate)

    # attack-paths
    p_paths = subparsers.add_parser("attack-paths", help="Analyze multi-hop attack paths, lateral movement, and deterministic choke points")
    p_paths.add_argument("--export", default=None, help="Export attack paths report JSON to path")
    p_paths.add_argument("--no-narrative", action="store_true", help="Skip AI narrative generation (graph only)")
    p_paths.set_defaults(func=cmd_attack_paths)

    # query
    p_query = subparsers.add_parser("query", help="Query findings inventory using plain natural language")
    p_query.add_argument("query", help="Natural language query string (e.g. 'Show critical findings in prod with EPSS > 40%%')")
    p_query.add_argument("--export", default=None, help="Export query result JSON to path")
    p_query.set_defaults(func=cmd_query)

    # next-checks
    p_nc = subparsers.add_parser("next-checks", help="Generate advisory scanner next-check verification playbooks")
    p_nc.add_argument("--id", default=None, help="Finding ID (e.g. SEC-001)")
    p_nc.add_argument("--all", action="store_true", help="Generate global verification playbook for all findings")
    p_nc.add_argument("--safe-only", action="store_true", help="Filter suggestions to only SAFE_READ_ONLY checks")
    p_nc.add_argument("--export", default=None, help="Export next-check plan JSON to path")
    p_nc.set_defaults(func=cmd_next_checks)

    # signoff
    p_signoff = subparsers.add_parser("signoff", help="Human-in-the-Loop review & sign-off state machine management")
    signoff_sub = p_signoff.add_subparsers(dest="signoff_action", required=True)

    # signoff list
    so_list = signoff_sub.add_parser("list", help="List all advisory signoff records")
    so_list.add_argument("--state", choices=["DRAFT", "PENDING_REVIEW", "APPROVED", "REJECTED", "DISPATCHED"], help="Filter by review state")

    # signoff view
    so_view = signoff_sub.add_parser("view", help="View signoff record details and remediation diff")
    so_view.add_argument("id", help="Item ID (e.g. SEC-001, CLU-001)")

    # signoff approve
    so_app = signoff_sub.add_parser("approve", help="Approve an advisory proposal with optional human edits")
    so_app.add_argument("id", help="Item ID (e.g. SEC-001, CLU-001)")
    so_app.add_argument("--analyst", required=True, help="Analyst email or SSO identity")
    so_app.add_argument("--notes", default=None, help="Analyst triage or approval notes")
    so_app.add_argument("--edit", default=None, help="Adjusted remediation text string")
    so_app.add_argument("--edit-file", default=None, help="Path to text/markdown file with adjusted remediation")

    # signoff reject
    so_rej = signoff_sub.add_parser("reject", help="Reject an advisory proposal (e.g. false positive, duplicate)")
    so_rej.add_argument("id", help="Item ID (e.g. SEC-001, CLU-001)")
    so_rej.add_argument("--analyst", required=True, help="Analyst email or SSO identity")
    so_rej.add_argument("--reason", required=True, choices=["FALSE_POSITIVE", "DUPLICATE_REPORT", "COMPENSATING_CONTROL_ACTIVE", "RISK_ACCEPTED", "OUT_OF_SCOPE", "OTHER"], help="Structured rejection reason")
    so_rej.add_argument("--notes", default=None, help="Justification notes for rejection")

    # signoff reopen
    so_reopen = signoff_sub.add_parser("reopen", help="Submit a DRAFT or reopen a REJECTED/APPROVED proposal into PENDING_REVIEW")
    so_reopen.add_argument("id", help="Item ID (e.g. SEC-001, CLU-001)")
    so_reopen.add_argument("--analyst", required=True, help="Analyst email or SSO identity")
    so_reopen.add_argument("--notes", default=None, help="Notes explaining why the item is submitted/reopened")

    # signoff audit-verify
    signoff_sub.add_parser("audit-verify", help="Cryptographically verify the SHA-256 hash chain of the audit log")

    p_signoff.set_defaults(func=cmd_signoff)

    # dispatch
    p_disp = subparsers.add_parser("dispatch", help="Dispatch an approved advisory item to Jira, GitHub, or ServiceNow")
    p_disp.add_argument("--id", required=True, help="Item ID to dispatch (must be APPROVED)")
    p_disp.add_argument("--target", required=True, choices=["jira", "github_issue", "github_pr", "servicenow", "mock_export"], help="Destination platform")
    p_disp.add_argument("--analyst", default="secops-analyst@corp.internal", help="Authorizing analyst identity")
    p_disp.add_argument("--dry-run", action="store_true", help="Perform dry-run simulation without modifying external systems")
    p_disp.add_argument("--project", default=None, help="Jira project key override (e.g. SEC)")
    p_disp.add_argument("--repo", default=None, help="GitHub repository override (e.g. org/repo)")
    p_disp.add_argument("--base-branch", default=None, help="GitHub PR base branch override (e.g. main)")
    p_disp.add_argument("--branch-name", default=None, help="GitHub PR source branch name override")
    p_disp.add_argument("--file-path", default=None, help="Repository path for committed patch/remediation file")
    p_disp.add_argument("--ready", action="store_true", help="Mark GitHub PR ready for review (default creates a draft PR)")
    p_disp.set_defaults(func=cmd_dispatch)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
