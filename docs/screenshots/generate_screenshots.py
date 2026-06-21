"""
Generates terminal-style HTML screenshots for the README.
Run: python3 docs/screenshots/generate_screenshots.py
Outputs: docs/screenshots/*.html
"""

import subprocess, os, sys

OUTPUT_DIR = os.path.dirname(__file__)

TERMINAL_CSS = """
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&display=swap');
  body { margin: 0; background: #0a0a0f; display: flex; align-items: center; justify-content: center; min-height: 100vh; font-family: 'JetBrains Mono', 'Courier New', monospace; }
  .window { width: 760px; border-radius: 12px; overflow: hidden; box-shadow: 0 32px 80px rgba(0,0,0,.8), 0 0 0 1px rgba(255,255,255,.06); }
  .titlebar { background: #1e1e2e; padding: 12px 16px; display: flex; align-items: center; gap: 8px; border-bottom: 1px solid rgba(255,255,255,.08); }
  .dot { width: 12px; height: 12px; border-radius: 50%; }
  .dot.r { background: #ff5f57; } .dot.y { background: #febc2e; } .dot.g { background: #28c840; }
  .title { margin-left: 8px; color: rgba(255,255,255,.4); font-size: 12px; }
  .terminal { background: #13131f; padding: 24px; font-size: 13px; line-height: 1.65; }
  .prompt { color: #7c6af7; } .cmd { color: #e2e8f0; }
  .low    { color: #22c55e; font-weight: bold; }
  .medium { color: #f59e0b; font-weight: bold; }
  .high   { color: #ef4444; font-weight: bold; }
  .block  { color: #ef4444; font-weight: bold; }
  .install{ color: #22c55e; font-weight: bold; }
  .warn   { color: #f59e0b; font-weight: bold; }
  .dim    { color: rgba(255,255,255,.35); }
  .accent { color: #38bdf8; }
  .rule   { color: #a78bfa; }
  .info-badge { color: #64748b; }
  .cyan   { color: #06b6d4; }
  .white  { color: #e2e8f0; }
  .sep    { color: rgba(255,255,255,.12); }
  pre     { margin: 0; white-space: pre-wrap; word-break: break-word; }
</style>
"""

def window(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">{TERMINAL_CSS}</head><body>
<div class="window">
  <div class="titlebar">
    <div class="dot r"></div><div class="dot y"></div><div class="dot g"></div>
    <span class="title">{title}</span>
  </div>
  <div class="terminal"><pre>{body}</pre></div>
</div>
</body></html>"""


# ── Screenshot 1: Safe package ───────────────────────────────────────────────
safe = (
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">safe-pip scan requests</span>\n\n'
    '<span class="accent">safe-pip</span> <span class="dim">— Python package security scanner</span>\n'
    '<span class="sep">────────────────────────────────────────────────────────</span>\n\n'
    '<span class="dim">Engine: local rule-based scorer</span>\n\n\n'
    '  <span class="white">requests v2.34.2</span>  score <span class="low">0/100</span>  <span class="low">LOW</span>  <span class="install">✓ INSTALL</span>  3.2s\n'
    '  <span class="dim">author: Kenneth Reitz  ·  releases: 163  ·  downloads: 1.5B/mo  ·  no CVEs  ·  code: clean</span>\n'
    '  <span class="dim">code 0  rep 100  typo 0  dep 48  maint 0</span>\n\n'
    '  <span class="dim">●</span> <span class="dim">Reputation  \'requests\' is a well-known, widely-trusted PyPI package</span>\n\n'
    '  <span class="dim">\'requests\' is a well-established package with a strong security track record.</span>\n'
    '  <span class="low">Safe to install.</span>\n\n'
    '  <span class="rule">⚑ allowlist: \'requests\' is trusted</span>\n\n'
    '  <span class="dim">Decision:</span> <span class="install">✓ INSTALL</span>  <span class="dim">\'requests\' is a well-known, widely-trusted PyPI package</span>\n'
)

# ── Screenshot 2: Warning (CVEs) ─────────────────────────────────────────────
warn = (
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">safe-pip scan pycrypto</span>\n\n'
    '<span class="accent">safe-pip</span> <span class="dim">— Python package security scanner</span>\n'
    '<span class="sep">────────────────────────────────────────────────────────</span>\n\n'
    '<span class="dim">Engine: local rule-based scorer</span>\n\n\n'
    '  <span class="white">pycrypto v2.6.1</span>  score <span class="medium">52/100</span>  <span class="medium">MEDIUM</span>  <span class="warn">⚠ WARN</span>  5.1s\n'
    '  <span class="dim">author: Dwayne C. Litzenberger  ·  releases: 13  ·  CVEs: 4  ·  code: 2 high</span>\n'
    '  <span class="dim">code 40  rep 50  typo 0  dep 0  maint 0</span>\n\n'
    '  <span class="high">●</span> <span class="white">Code  1 critical CVE(s) — CVE-2018-6594, CVE-2013-7459</span>\n'
    '  <span class="high">●</span> <span class="white">Code  Install hook abuse in setup.py: os.system("chmod 0755 configure")</span>\n'
    '  <span class="high">●</span> <span class="white">Code  exec/eval on non-constant argument in setup.py</span>\n\n'
    '  <span class="dim">\'pycrypto\' shows multiple high-severity risk signals. Review before installing.</span>\n'
    '  <span class="warn">Review findings before installing.</span>\n\n'
    '  <span class="dim">Decision:</span> <span class="warn">⚠ WARN</span>  <span class="dim">1 critical CVE(s) — CVE-2018-6594</span>\n'
)

# ── Screenshot 3: Blocked (typosquat) ────────────────────────────────────────
block = (
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">safe-pip scan langchian</span>\n\n'
    '<span class="accent">safe-pip</span> <span class="dim">— Python package security scanner</span>\n'
    '<span class="sep">────────────────────────────────────────────────────────</span>\n\n'
    '<span class="dim">Engine: local rule-based scorer</span>\n\n\n'
    '  <span class="white">langchian v0.2.5</span>  score <span class="high">100/100</span>  <span class="high">HIGH</span>  <span class="block">✕ BLOCK</span>  3.4s\n'
    '  <span class="dim">age: 0.4y  ·  releases: 4  ·  no CVEs  ·</span> <span class="high">KNOWN THREAT</span>  <span class="dim">·  code: 2 high</span>\n'
    '  <span class="dim">code 0  rep 50  typo 100  dep 64  maint 0</span>\n\n'
    '  <span class="high">●</span> <span class="white">Supply Chain  Confirmed threat: typosquat targeting \'langchain\'</span>\n'
    '  <span class="medium">●</span> <span class="white">Code  Outbound network call in splitter.py</span>\n'
    '  <span class="medium">●</span> <span class="white">Code  High release velocity: 1.2 releases/day (4 total)</span>\n'
    '  <span class="dim">●</span> <span class="dim">Reputation  Package is less than 1 year old (4.8 months)</span>\n\n'
    '  <span class="dim">\'langchian\' presents high risk. Blocking installation is strongly advised.</span>\n'
    '  <span class="block">Do not install this package.</span>\n\n'
    '  <span class="rule">⚑ typosquat: package is in the known-threat database</span>\n\n'
    '  <span class="dim">Decision:</span> <span class="block">✕ BLOCK</span>  <span class="dim">Confirmed threat: typosquat targeting \'langchain\'</span>\n'
)

# ── Screenshot 4: SBOM ────────────────────────────────────────────────────────
sbom = (
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">safe-pip sbom requests flask numpy --output sbom.json</span>\n\n'
    '<span class="accent">safe-pip sbom</span> <span class="dim">— scanning 3 package(s)</span>\n\n'
    '  <span class="dim">requests</span> → score <span class="low">0</span> <span class="install">INSTALL</span>\n'
    '  <span class="dim">flask</span>    → score <span class="low">0</span> <span class="install">INSTALL</span>\n'
    '  <span class="dim">numpy</span>    → score <span class="low">0</span> <span class="install">INSTALL</span>\n\n'
    '<span class="low">✓</span> SBOM written to <span class="white">sbom.json</span>\n'
    '  <span class="dim">CycloneDX SBOM — 3 components, 0 blocked, 0 warned</span>\n\n'
    '<span class="dim">┌─────────────────────────────────────────────────┐</span>\n'
    '<span class="dim">│</span>  <span class="accent">sbom.json</span>  <span class="dim">(CycloneDX 1.4)                        │</span>\n'
    '<span class="dim">│</span>  bomFormat:    CycloneDX                        <span class="dim">│</span>\n'
    '<span class="dim">│</span>  specVersion:  1.4                              <span class="dim">│</span>\n'
    '<span class="dim">│</span>  components:   3                                <span class="dim">│</span>\n'
    '<span class="dim">│</span>    pkg:pypi/requests@2.34.2  score=0  INSTALL   <span class="dim">│</span>\n'
    '<span class="dim">│</span>    pkg:pypi/flask@3.1.3      score=0  INSTALL   <span class="dim">│</span>\n'
    '<span class="dim">│</span>    pkg:pypi/numpy@2.4.6      score=0  INSTALL   <span class="dim">│</span>\n'
    '<span class="dim">└─────────────────────────────────────────────────┘</span>\n'
)

# ── Screenshot 5: Watch mode ──────────────────────────────────────────────────
watch = (
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">safe-pip watch enable</span>\n\n'
    '<span class="accent">safe-pip watch</span> <span class="dim">— enabling</span>\n\n'
    '<span class="low">✓</span> Shim installed → <span class="dim">C:\\Users\\busup\\AppData\\Roaming\\safe-pip\\shims\\pip.bat</span>\n'
    '<span class="low">✓</span> Real pip       → <span class="dim">"C:\\Users\\busup\\AppData\\Local\\Python\\bin\\pip.exe"</span>\n'
    '<span class="low">✓</span> PATHEXT updated — .BAT now resolves before .EXE.\n'
    '<span class="low">✓</span> PowerShell alias written to 2 profile(s):\n'
    '   <span class="dim">C:\\Users\\busup\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1</span>\n'
    '   <span class="dim">C:\\Users\\busup\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1</span>\n\n'
    '<span class="white">CMD coverage:</span>\n'
    '  <span class="low">✓</span> pip.bat installed → <span class="dim">C:\\Users\\busup\\AppData\\Local\\Python\\bin\\pip.bat</span>\n'
    '  <span class="low">✓</span> CMD prompt <span class="white">and</span> PowerShell are both covered.\n\n'
    '<span class="warn">⚠</span>  Open a <span class="white">new terminal</span> for changes to take effect.\n\n'
    '<span class="dim">Every </span><span class="white">pip install X</span><span class="dim"> will be scanned in CMD, PowerShell, and Admin CMD.</span>\n\n'
    '<span class="prompt">PS C:\\Users\\busup></span> <span class="cmd">pip install colourama</span>\n\n'
    '  <span class="high">colourama v?</span>  score <span class="high">100/100</span>  <span class="high">HIGH</span>  <span class="block">✕ BLOCK</span>  2.1s\n'
    '  <span class="high">●</span> <span class="white">Supply Chain  Confirmed threat: typosquat targeting \'colorama\'</span>\n'
    '  <span class="block">Do not install this package.</span>\n'
)

screenshots = {
    "01_safe_package.html": ("safe-pip — Safe Package", safe),
    "02_warn_cve.html":     ("safe-pip — CVE Warning",  warn),
    "03_block_typosquat.html": ("safe-pip — Blocked Threat", block),
    "04_sbom.html":         ("safe-pip — SBOM Generation", sbom),
    "05_watch_mode.html":   ("safe-pip — Watch Mode",   watch),
}

for filename, (title, body) in screenshots.items():
    path = os.path.join(OUTPUT_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(window(title, body))
    print(f"✓ {filename}")

print(f"\nAll screenshots written to {OUTPUT_DIR}")
