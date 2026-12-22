# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Sylvode SD, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email: **soc@sylvode.org**

You may also use GitHub private vulnerability reporting: open the repository's Security tab and choose "Report a vulnerability", or go to <https://github.com/sylvode/sd/security/advisories/new>.

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Response Timeline

- **Acknowledgment:** Within 48 hours
- **Initial assessment:** Within 1 week
- **Fix and disclosure:** Coordinated with reporter

## Scope

The following are in scope for security reports:

- Vulnerabilities in the `sd` CLI binary
- Vulnerabilities in the scan engine (false negatives, bypasses)
- Quarantine vault encryption weaknesses
- Signature update verification bypasses
- Privilege escalation in daemon mode
- Code injection via crafted files (e.g., malicious YARA rules, signature files)

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x (latest release line, on `main`) | Yes |
| Older release lines | No |

## Security Design

Sylvode SD is designed with security in mind:

- **Quarantine:** AES-256-GCM authenticated encryption
- **Updates:** Ed25519 signature verification applies only to the self-hosted update-server path (`update_server_url`). The default `sd update` path downloads the signatures repository tarball over TLS without a signature check; signed packages are planned.
- **No unsafe without justification:** All `unsafe` blocks require `// SAFETY:` documentation
- **No `unwrap` in production:** All error paths are explicitly handled
- **Parameterized queries:** No SQL injection vectors
