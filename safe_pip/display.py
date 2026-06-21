"""
Display layer — Rich terminal output for safe-pip scan results.

Renders scan results, batch summary tables, and progress indicators
using the Rich library. Also provides plain-text and JSON output modes.

Public API:
    print_header()
    print_result(result, policy_eval)
    print_plain(result, policy_eval)
    print_json_result(result, policy_eval)
    print_batch_table(results)
    make_progress() → Progress context manager
    STAGE_LABELS: dict[str, str]
"""

from __future__ import annotations

import json

from rich import box as rbox
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.table import Table

console = Console()

# ---------------------------------------------------------------------------
# Stage labels shown in the progress spinner
# ---------------------------------------------------------------------------

STAGE_LABELS: dict[str, str] = {
    "intercept":       "Intercepting pip install…",
    "cache_hit":       "Cache hit — using recent scan result",
    "pypi_fetch":      "Fetching PyPI metadata…",
    "pypi_fetch_done": "PyPI metadata loaded",
    "pypi_not_found":  "Package not found on PyPI!",
    "typosquat":       "Running typosquat detection…",
    "osv_lookup":      "Querying OSV vulnerability database…",
    "osv_done":        "CVE lookup complete",
    "osv_error":       "CVE lookup failed (non-fatal)",
    "dl_stats":        "Fetching download statistics…",
    "dl_done":         "Download stats loaded",
    "dl_error":        "Download stats unavailable (non-fatal)",
    "static":          "Running static analysis…",
    "reputation":      "Checking reputation signals…",
    "ai_scoring":      "Scoring risk…",
    "release_analysis": "Analysing release patterns…",
    "release_done":    "Release analysis complete",
    "code_scan":       "Inspecting package source code…",
    "code_done":       "Code scan complete",
    "code_skip":       "Code scan skipped (package too large)",
}

# ---------------------------------------------------------------------------
# Color helpers
# ---------------------------------------------------------------------------

_VERDICT_COLOR = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red"}
_DECISION_COLOR = {"INSTALL": "green", "WARN": "yellow", "BLOCK": "red"}
_DECISION_ICON = {"INSTALL": "✓", "WARN": "⚠", "BLOCK": "✕"}
_LEVEL_COLOR = {"low": "green", "medium": "yellow", "high": "red"}


def _vc(verdict: str) -> str:
    return _VERDICT_COLOR.get(verdict, "white")


def _dc(decision: str) -> str:
    return _DECISION_COLOR.get(decision, "white")


def _score_color(score: int | None) -> str:
    if score is None:
        return "white"
    if score <= 30:
        return "green"
    if score <= 65:
        return "yellow"
    return "red"


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

def print_header() -> None:
    console.print()
    console.print(
        "[bold cyan]safe-pip[/bold cyan] [dim]— Python package security scanner[/dim]"
    )
    console.print(Rule(style="dim"))
    console.print()


# ---------------------------------------------------------------------------
# Progress spinner
# ---------------------------------------------------------------------------

def make_progress() -> Progress:
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )


# ---------------------------------------------------------------------------
# Rich result display
# ---------------------------------------------------------------------------

def print_result(result: dict, pol: dict) -> None:
    """Render a full Rich-formatted scan result panel."""
    ai       = result.get("ai") or {}
    pypi     = result.get("pypi") or {}
    typo     = result.get("typo") or {}
    osv_res  = result.get("osv") or {}
    dl       = result.get("dl_stats") or {}

    pkg      = result.get("package", "?")
    score    = ai.get("score")
    verdict  = ai.get("verdict", "LOW")
    decision = pol.get("final_decision", ai.get("decision", "INSTALL"))
    elapsed  = result.get("elapsed", 0)
    from_cache = result.get("from_cache", False)

    # Build timing label: cache hits say "(cached)" instead of "0.0s"
    if from_cache:
        timing_label = "[dim](cached)[/dim]"
    else:
        timing_label = f"[dim]{max(elapsed, 0.01):.2f}s[/dim]"

    sc_color  = _score_color(score)
    ver_color = _vc(verdict)
    dec_color = _dc(decision)
    dec_icon  = _DECISION_ICON.get(decision, "?")

    # ── Header line ──────────────────────────────────────────────────────────
    console.print()
    console.print(
        f"  [bold white]{pkg}[/bold white] "
        f"[dim]v{pypi.get('version', '?')}[/dim]  "
        f"[{sc_color}]score {score}/100[/{sc_color}]  "
        f"[{ver_color}]{verdict}[/{ver_color}]  "
        f"[bold {dec_color}]{dec_icon} {decision}[/bold {dec_color}]"
        f"  {timing_label}"
    )

    # ── Quick facts row ──────────────────────────────────────────────────────
    facts: list[str] = []
    pkg_on_pypi = bool(pypi.get("version"))   # True only when we have real PyPI data

    if pkg_on_pypi:
        # Only show metadata facts when we actually have PyPI data
        if pypi.get("author"):
            facts.append(f"author: {pypi['author'][:30]}")
        if pypi.get("age_years") is not None:
            facts.append(f"age: {pypi['age_years']}y")
        if pypi.get("release_count"):
            facts.append(f"releases: {pypi['release_count']}")
        if dl.get("human") and dl.get("human") != "unknown":
            facts.append(f"downloads: {dl['human']}")
        # CVE count — only meaningful when we have real PyPI metadata
        cve_count = osv_res.get("total", 0)
        if cve_count:
            facts.append(f"[red]CVEs: {cve_count}[/red]")
        else:
            facts.append("[green]no CVEs[/green]")
    else:
        # Package not found on PyPI — show a single clear status, no fake metadata
        cve_count = 0
        facts.append("[dim]not on PyPI[/dim]")

    if typo.get("known_threat"):
        facts.append("[bold red]KNOWN THREAT[/bold red]")
    elif typo.get("likely_typosquat") and typo.get("similar_legit_package"):
        facts.append(
            f"[yellow]typosquat of {typo['similar_legit_package']}[/yellow]"
        )

    # Code scan info
    code_res = result.get("code") or {}
    if code_res.get("files_scanned", 0) > 0:
        n   = code_res["files_scanned"]
        crit = sum(1 for f in code_res.get("findings", []) if f["severity"] == "critical")
        hi   = sum(1 for f in code_res.get("findings", []) if f["severity"] == "high")
        if crit:
            facts.append(f"[bold red]code: {crit} critical[/bold red]")
        elif hi:
            facts.append(f"[red]code: {hi} high[/red]")
        else:
            facts.append(f"[green]code: {n} files clean[/green]")

    # Release anomaly info — suppress for trusted/allowlisted packages to reduce noise
    rel_res = result.get("release") or {}
    is_trusted = result.get("ai", {}).get("score", 100) == 0 and \
                 pol.get("final_decision", "") == "INSTALL"
    if rel_res.get("burst_detected") and not is_trusted:
        facts.append("[red]burst releases[/red]")
    elif rel_res.get("dormancy_break") and not is_trusted:
        facts.append("[yellow]dormancy break[/yellow]")

    console.print("  " + "  ·  ".join(facts))

    # ── Metrics bar ──────────────────────────────────────────────────────────
    metrics = ai.get("metrics", {})
    if metrics:
        metric_parts = []
        for label, key in [
            ("code",    "code_risk"),
            ("rep",     "reputation"),
            ("typo",    "typosquat"),
            ("dep",     "dependency"),
            ("maint",   "maintenance"),
        ]:
            val = metrics.get(key, 0)
            color = _score_color(val)
            metric_parts.append(f"[dim]{label}[/dim] [{color}]{val}[/{color}]")
        console.print("  " + "  ".join(metric_parts))

    # ── Findings ─────────────────────────────────────────────────────────────
    findings = ai.get("findings", [])
    if findings:
        console.print()
        for finding in findings:
            level    = finding.get("level", "low")
            category = finding.get("category", "General")
            text     = finding.get("text", "")
            lc       = _LEVEL_COLOR.get(level, "white")
            # Escape brackets so Rich doesn't treat code snippets as markup tags
            from rich.markup import escape as _re
            console.print(
                f"  [{lc}]●[/{lc}] [dim]{category}[/dim]  {_re(text)}"
            )

    # ── Analysis & recommendation ─────────────────────────────────────────────
    if ai.get("analysis"):
        console.print()
        console.print(f"  [dim]{ai['analysis']}[/dim]")
    if ai.get("recommendation"):
        console.print(f"  [italic]{ai['recommendation']}[/italic]")

    # ── Policy rule triggers ─────────────────────────────────────────────────
    triggered = pol.get("triggered_rules", [])
    if triggered:
        console.print()
        for rule_msg in triggered:
            console.print(f"  [yellow]⚑ {rule_msg}[/yellow]")

    # ── Decision reason ──────────────────────────────────────────────────────
    if ai.get("decision_reason"):
        from rich.markup import escape as _re
        console.print()
        console.print(
            f"  Decision: [{dec_color}]{dec_icon} {decision}[/{dec_color}]"
            f"  [dim]{_re(ai['decision_reason'])}[/dim]"
        )

    # ── Did you mean? (typosquat suggestion) ─────────────────────────────────
    if typo.get("likely_typosquat") and typo.get("similar_legit_package"):
        legit = typo["similar_legit_package"]
        console.print()
        console.print(
            f"  [dim]Did you mean:[/dim] [bold cyan]{legit}[/bold cyan]"
            f"  [dim](run: pip install {legit})[/dim]"
        )

    # ── Suggested replacement (known deprecated/unsafe packages) ─────────────
    replacement = result.get("suggested_replacement")
    if replacement and decision in ("WARN", "BLOCK"):
        console.print()
        console.print(
            f"  [dim]Suggested replacement:[/dim] [bold green]{replacement}[/bold green]"
            f"  [dim](run: pip install {replacement})[/dim]"
        )

    console.print()


# ---------------------------------------------------------------------------
# Plain text display
# ---------------------------------------------------------------------------

def print_plain(result: dict, pol: dict) -> None:
    """Minimal plain-text output for CI/scripting."""
    ai       = result.get("ai") or {}
    pypi     = result.get("pypi") or {}
    pkg      = result.get("package", "?")
    score    = ai.get("score", "?")
    verdict  = ai.get("verdict", "?")
    decision = pol.get("final_decision", ai.get("decision", "?"))
    elapsed  = result.get("elapsed", 0)
    version  = pypi.get("version", "?")
    timing   = "cached" if result.get("from_cache") else f"{max(elapsed, 0.01):.2f}s"

    print(f"[safe-pip] {pkg} v{version} | score={score} | {verdict} | {decision} | {timing}")

    findings = ai.get("findings", [])
    for f in findings:
        print(f"  [{f.get('level','?').upper()}] {f.get('category','')}: {f.get('text','')}")

    triggered = pol.get("triggered_rules", [])
    for rule_msg in triggered:
        print(f"  RULE: {rule_msg}")


# ---------------------------------------------------------------------------
# JSON display
# ---------------------------------------------------------------------------

def print_json_result(result: dict, pol: dict) -> None:
    """Emit a single JSON object for machine consumption."""
    ai   = result.get("ai") or {}
    pypi = result.get("pypi") or {}
    dl   = result.get("dl_stats") or {}

    pkg_on_pypi = bool(pypi.get("version"))   # False for typosquats / not-found packages

    out = {
        "package":   result.get("package"),
        "version":   pypi.get("version"),        # None when not on PyPI
        "on_pypi":   pkg_on_pypi,
        "score":     ai.get("score"),
        "verdict":   ai.get("verdict"),
        "decision":  pol.get("final_decision"),
        "trust_score": ai.get("trust_score"),
        # CVE count is only meaningful when we have real PyPI data and OSV returned results
        "known_cves":  ai.get("known_cves", 0) if pkg_on_pypi else None,
        # Downloads only shown when on PyPI with real stats
        "downloads":   dl.get("human") if (pkg_on_pypi and dl.get("human") != "unknown") else None,
        "metrics":     ai.get("metrics", {}),
        "findings":    ai.get("findings", []),
        "analysis":    ai.get("analysis"),
        "recommendation": ai.get("recommendation"),
        "suggested_replacement": result.get("suggested_replacement"),
        "did_you_mean": (result.get("typo") or {}).get("similar_legit_package")
                        if (result.get("typo") or {}).get("likely_typosquat") else None,
        "triggered_rules": pol.get("triggered_rules", []),
        "elapsed":     result.get("elapsed"),
        "cached":      result.get("from_cache", False),
        "timestamp":   result.get("timestamp"),
        "dependencies": result.get("dependencies"),  # populated by --deps flag
    }
    print(json.dumps(out, indent=2, default=str))


# ---------------------------------------------------------------------------
# Batch summary table
# ---------------------------------------------------------------------------

def print_batch_table(results: list[dict]) -> None:
    """Print a Rich summary table for a batch scan."""
    if not results:
        console.print("[dim]No results to display.[/dim]")
        return

    table = Table(
        box=rbox.SIMPLE_HEAD,
        show_lines=False,
        padding=(0, 1),
        title="[bold]Batch Scan Summary[/bold]",
    )
    table.add_column("Package",   style="white",  no_wrap=True)
    table.add_column("Version",   style="dim",    no_wrap=True)
    table.add_column("Score",     justify="right", no_wrap=True)
    table.add_column("Verdict",   no_wrap=True)
    table.add_column("CVEs",      justify="right", no_wrap=True)
    table.add_column("Downloads", no_wrap=True)
    table.add_column("Decision",  no_wrap=True)

    total = blocked = warned = installed = 0

    for r in results:
        ai   = r.get("ai") or {}
        pypi = r.get("pypi") or {}
        dl   = r.get("dl_stats") or {}
        osv_res = r.get("osv") or {}

        pkg      = r.get("package", "?")
        version  = pypi.get("version") or "—"
        score    = ai.get("score")
        verdict  = ai.get("verdict", "LOW")
        decision = ai.get("decision", "INSTALL")

        pkg_on_pypi = bool(pypi.get("version"))

        # Only show CVE and download data when we have real PyPI metadata
        cves      = osv_res.get("total", 0) if pkg_on_pypi else None
        downloads = (dl.get("human") if pkg_on_pypi and dl.get("human") != "unknown"
                     else ("—" if pkg_on_pypi else "[dim]N/A[/dim]"))

        sc_color  = _score_color(score)
        ver_color = _vc(verdict)
        dec_color = _dc(decision)
        dec_icon  = _DECISION_ICON.get(decision, "?")

        score_str = f"[{sc_color}]{score}[/{sc_color}]" if score is not None else "[dim]?[/dim]"
        cve_str   = (f"[red]{cves}[/red]" if cves
                     else (str(cves) if pkg_on_pypi else "[dim]N/A[/dim]"))

        table.add_row(
            pkg,
            version,
            score_str,
            f"[{ver_color}]{verdict}[/{ver_color}]",
            cve_str,
            f"[dim]{downloads}[/dim]",
            f"[bold {dec_color}]{dec_icon} {decision}[/bold {dec_color}]",
        )

        total += 1
        if decision == "BLOCK":
            blocked += 1
        elif decision == "WARN":
            warned += 1
        else:
            installed += 1

    console.print()
    console.print(table)
    console.print(
        f"  [dim]Total: {total}  "
        f"[green]✓ {installed}[/green]  "
        f"[yellow]⚠ {warned}[/yellow]  "
        f"[red]✕ {blocked}[/red][/dim]"
    )

    # ── Highest Risk & Overall Project Score ─────────────────────────────────
    # Collect scored packages (those with real PyPI data)
    scored = [
        (r.get("package","?"), (r.get("ai") or {}).get("score", 0) or 0,
         (r.get("ai") or {}).get("verdict","LOW"),
         (r.get("ai") or {}).get("decision","INSTALL"))
        for r in results
        if (r.get("pypi") or {}).get("version") or (r.get("ai") or {}).get("score", 0)
    ]
    scored.sort(key=lambda x: x[1], reverse=True)
    top_risky = [(pkg, s, v, d) for pkg, s, v, d in scored if s > 0][:5]

    if top_risky:
        console.print("  [dim]Highest Risk:[/dim]")
        for i, (pkg, s, v, d) in enumerate(top_risky, 1):
            color = "red" if d == "BLOCK" else "yellow" if d == "WARN" else "white"
            console.print(f"  [dim]{i}.[/dim] [{color}]{pkg}[/{color}]  [dim]score {s}[/dim]")

    # Overall project score: mean of all package scores, capped at 100
    if scored:
        all_scores = [s for _, s, _, _ in scored]
        # Weight: max score has the most influence — use 70% max + 30% mean
        mean_score  = sum(all_scores) / len(all_scores)
        max_score   = max(all_scores)
        proj_score  = round(max_score * 0.7 + mean_score * 0.3)
        proj_score  = min(proj_score, 100)
        p_color = "red" if proj_score >= 65 else "yellow" if proj_score >= 20 else "green"
        console.print()
        console.print(
            f"  Overall Project Score: [{p_color}]{proj_score}/100[/{p_color}]"
            + ("  [red]— blocked packages present[/red]" if blocked else
               "  [yellow]— review warnings[/yellow]" if warned else
               "  [green]— all packages safe[/green]")
        )

    console.print()
