"""
SBOM (Software Bill of Materials) generation.

Produces CycloneDX 1.4 JSON — the industry standard format accepted by
GitHub Dependency Review, FOSSA, Snyk, and most enterprise security tools.

Usage:
    safe-pip sbom requests numpy flask > sbom.json
    safe-pip sbom -r requirements.txt --output sbom.json
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger(__name__)

CYCLONEDX_VERSION  = "1.4"
CYCLONEDX_BOM_FORMAT = "CycloneDX"
SPEC_VERSION       = "1.4"


def _component(pkg: str, scan_result: dict) -> dict:
    """Build a CycloneDX component dict from a scan result."""
    version   = scan_result.get("version", "unknown")
    purl      = f"pkg:pypi/{pkg.lower()}@{version}"
    cves      = scan_result.get("known_cves", 0)
    score     = scan_result.get("score", 0)
    verdict   = scan_result.get("verdict", "UNKNOWN")
    decision  = scan_result.get("decision", "UNKNOWN")
    findings  = scan_result.get("findings", [])

    # Build vulnerabilities list
    vulns = []
    for f in findings:
        if f.get("category") == "Code" and "CVE-" in f.get("text", ""):
            cve_matches = __import__("re").findall(r"CVE-\d{4}-\d+", f["text"])
            for cve in cve_matches:
                vulns.append({
                    "id": cve,
                    "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{cve}"},
                    "ratings": [{"severity": f.get("level", "unknown")}],
                })

    # Properties — safe-pip specific metadata
    properties = [
        {"name": "safe-pip:score",    "value": str(score)},
        {"name": "safe-pip:verdict",  "value": verdict},
        {"name": "safe-pip:decision", "value": decision},
    ]
    for i, f in enumerate(findings[:5]):
        properties.append({
            "name":  f"safe-pip:finding:{i}",
            "value": f"{f.get('level','?').upper()} — {f.get('text','')[:120]}",
        })

    comp = {
        "type":    "library",
        "bom-ref": purl,
        "name":    pkg,
        "version": version,
        "purl":    purl,
        "properties": properties,
    }

    # Author/description from scan
    author = scan_result.get("author")
    if author and author not in ("unknown", ""):
        comp["author"] = author

    desc = scan_result.get("analysis", "")
    if desc:
        comp["description"] = desc[:256]

    # Licenses
    license_str = scan_result.get("license", "")
    if license_str and license_str not in ("not specified", "unknown", ""):
        comp["licenses"] = [{"expression": license_str}]

    if vulns:
        comp["vulnerabilities"] = vulns

    return comp


def generate(scan_results: list[tuple[str, dict]],
             tool_version: str = "1.0.0") -> dict:
    """
    Generate a CycloneDX 1.4 BOM from a list of (package_name, scan_result) tuples.

    Returns the BOM as a Python dict (call json.dumps to serialise).
    """
    now = datetime.now(tz=timezone.utc).isoformat()

    components = []
    for pkg, result in scan_results:
        if result and isinstance(result, dict):
            components.append(_component(pkg, result))

    bom = {
        "bomFormat":   CYCLONEDX_BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version":     1,
        "metadata": {
            "timestamp": now,
            "tools": [{
                "vendor":  "safe-pip",
                "name":    "safe-pip",
                "version": tool_version,
            }],
            "component": {
                "type":    "application",
                "name":    "scanned-environment",
                "version": "0.0.0",
            },
        },
        "components": components,
    }

    return bom


def summary(bom: dict) -> str:
    """Return a one-line human-readable summary of a BOM."""
    comps = bom.get("components", [])
    n     = len(comps)
    props = {
        p["name"].split(":")[-1]: p["value"]
        for c in comps
        for p in c.get("properties", [])
    }
    blocked = sum(1 for c in comps
                  for p in c.get("properties", [])
                  if p["name"] == "safe-pip:decision" and p["value"] == "BLOCK")
    warned  = sum(1 for c in comps
                  for p in c.get("properties", [])
                  if p["name"] == "safe-pip:decision" and p["value"] == "WARN")
    return f"CycloneDX SBOM — {n} components, {blocked} blocked, {warned} warned"
