# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ Active |
| < 1.0 | ❌ Unsupported |

## Reporting a Vulnerability

If you discover a security vulnerability in safe-pip, please **do not** open a
public GitHub issue.

Instead, report it privately:

1. Go to the repository's **Security** tab
2. Click **"Report a vulnerability"**
3. Fill in the details

Or email: **security@safe-pip.dev** (PGP key available on request)

### What to include
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Any suggested fix

### What to expect
- Acknowledgement within **48 hours**
- Status update within **7 days**
- Credit in the release notes (unless you prefer anonymity)

## Scope

In scope:
- Bypass of package scanning/blocking logic
- False negatives that allow malicious packages through
- Code execution vulnerabilities in the scanner itself
- Watch mode shim bypass

Out of scope:
- Theoretical attacks requiring physical access
- Social engineering
- Vulnerabilities in third-party dependencies (report to them directly)
