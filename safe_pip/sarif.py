"""
SARIF 2.1.0 report generator.

Produces a Static Analysis Results Interchange Format file that GitHub
uploads to the Security → Code scanning tab.

Usage:
  from safe_pip.sarif import build_sarif, write_sarif
  report = build_sarif(results)          # list of scan result dicts
  write_sarif(report, "results.sarif")
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__


# SARIF severity levels
_SARIF_LEVEL = {
    "HIGH":   "error",
    "MEDIUM": "warning",
    "LOW":    "note",
}

# Map our category names to CWE IDs for richer Security tab integration
_CWE_MAP = {
    "Code":         "CWE-506",   # Embedded Malicious Code
    "Network":      "CWE-912",   # Hidden Functionality
    "Reputation":   "CWE-1104",  # Use of Unmaintained Third Party
    "Supply Chain": "CWE-1357",  # Reliance on Insufficiently Trustworthy
    "Maintenance":  "CWE-1104",
    "Typosquat":    "CWE-1021",  # Improper Restriction of Rendered UI Layers
}


def _rule(pkg: str, verdict: str, category: str = "General") -> dict:
    """Build a SARIF rule definition for a package."""
    cwe = _CWE_MAP.get(category, "CWE-1357")
    level = _SARIF_LEVEL.get(verdict, "note")
    return {
        "id": f"safe-pip/{pkg}/{category.lower().replace(' ', '-')}",
        "name": f"SafePip{verdict.title()}Risk",
        "shortDescription": {
            "text": f"Package '{pkg}' flagged as {verdict} risk by safe-pip"
        },
        "fullDescription": {
            "text": (
                f"safe-pip scanned '{pkg}' and assigned a {verdict} risk verdict. "
                f"Review the findings and consider whether this package is appropriate "
                f"for your project."
            )
        },
        "helpUri": "https://github.com/safe-pip/safe-pip",
        "properties": {
            "tags": ["security", "supply-chain", "dependency"],
            "precision": "medium",
            "problem.severity": level,
            "security-severity": _cvss_str(verdict),
            "cwe": cwe,
        },
        "defaultConfiguration": {"level": level},
    }


def _cvss_str(verdict: str) -> str:
    """Approximate CVSS numeric string for GitHub Security severity mapping."""
    return {"HIGH": "8.0", "MEDIUM": "5.0", "LOW": "2.0"}.get(verdict, "2.0")


def _result(pkg: str, score: int, verdict: str, finding: dict,
            rule_id: str, req_file: Optional[str] = None) -> dict:
    """Build a single SARIF result entry for one finding."""
    level = _SARIF_LEVEL.get(verdict, "note")
    msg   = f"[{finding.get('category', 'Security')}] {finding.get('text', '')}"

    location = {
        "physicalLocation": {
            "artifactLocation": {
                "uri": req_file or "requirements.txt",
                "uriBaseId": "%SRCROOT%",
            },
            "region": {"startLine": 1},
        },
        "logicalLocations": [
            {
                "name": pkg,
                "kind": "package",
                "fullyQualifiedName": pkg,
            }
        ],
    }

    return {
        "ruleId":   rule_id,
        "level":    level,
        "message": {"text": msg},
        "locations": [location],
        "properties": {
            "safe-pip/score":   score,
            "safe-pip/verdict": verdict,
        },
    }


def build_sarif(scan_results: list, req_file: Optional[str] = None) -> dict:
    """
    Build a SARIF 2.1.0 document from a list of scan result dicts.

    Args:
        scan_results: list of dicts returned by scanner.scan()
        req_file: optional path to the requirements file being scanned

    Returns:
        SARIF dict ready for json.dumps()
    """
    rules   = []
    results = []
    seen_rule_ids: set = set()

    for sr in scan_results:
        pkg      = sr.get("package", "unknown")
        ai       = sr.get("ai") or {}
        score    = ai.get("score", 0)
        verdict  = ai.get("verdict", "LOW")
        findings = ai.get("findings", [])

        # Only emit findings for MEDIUM and HIGH packages
        if verdict == "LOW" and score < 30:
            continue

        for f in findings:
            if f.get("level") == "low" and verdict != "HIGH":
                continue   # skip low findings unless the whole package is HIGH

            category = f.get("category", "General")
            rule_id  = f"safe-pip/{pkg}/{category.lower().replace(' ', '-')}"

            if rule_id not in seen_rule_ids:
                rules.append(_rule(pkg, verdict, category))
                seen_rule_ids.add(rule_id)

            results.append(
                _result(pkg, score, verdict, f, rule_id, req_file=req_file)
            )

        # If no findings but still MEDIUM/HIGH, emit a generic one
        if not findings and verdict in ("MEDIUM", "HIGH"):
            rule_id = f"safe-pip/{pkg}/general"
            if rule_id not in seen_rule_ids:
                rules.append(_rule(pkg, verdict, "General"))
                seen_rule_ids.add(rule_id)
            results.append(
                _result(
                    pkg, score, verdict,
                    {"category": "General",
                     "text": ai.get("analysis", f"Package flagged as {verdict} risk")},
                    rule_id,
                    req_file=req_file,
                )
            )

    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name":            "safe-pip",
                        "version":         __version__,
                        "informationUri":  "https://github.com/safe-pip/safe-pip",
                        "organization":    "safe-pip",
                        "shortDescription": {
                            "text": "AI-powered pip package security scanner"
                        },
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "results": results,
                "columnKind":   "utf16CodeUnits",
                "properties": {
                    "safe-pip/total-scanned": len(scan_results),
                    "safe-pip/flagged":       len(results),
                    "safe-pip/generated-at":  datetime.now(timezone.utc).isoformat(),
                },
            }
        ],
    }


def write_sarif(sarif: dict, path: str):
    """Write a SARIF dict to a file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def sarif_summary(sarif: dict) -> str:
    """Return a one-line summary of a SARIF report."""
    runs    = sarif.get("runs", [])
    total   = sum(r.get("properties", {}).get("safe-pip/total-scanned", 0) for r in runs)
    flagged = sum(r.get("properties", {}).get("safe-pip/flagged", 0) for r in runs)
    return f"SARIF: {total} packages scanned, {flagged} findings emitted"
