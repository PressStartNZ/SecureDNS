# Security Policy

Thank you for helping keep **SecureDNS** and its users safe.

## Supported Versions

Only the latest published release receives security updates.

| Version | Supported |
| --- | --- |
| `latest` (`v2.2.x`) | :white_check_mark: |
| Older versions | :x: |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, report them privately using **GitHub Security Advisories** (**Security** tab → **Report a vulnerability**).

When reporting, please include:
- A clear description of the vulnerability and its potential impact.
- Steps to reproduce (or a minimal proof of concept).
- The SecureDNS version, deployment mode (Docker / reverse proxy / TLS mode), and relevant sanitized logs.

### Please Note

SecureDNS is a solo hobbyist project maintained in my spare time. While I appreciate every responsible disclosure, I cannot guarantee response times or fix timelines—it may take a while for me to review and address a report. If desired, reporters can be credited in the release notes once a fix is published.

## Defense-in-Depth Architecture

SecureDNS is designed with the following security invariants:
- **Pre-TLS stealth DoT (`:853`):** Invalid, missing, apex, pending, paused, or revoked SNI connections are dropped with **0 bytes sent** before TLS completes, with per-IP auto-banning and connection caps.
- **Local DNS Shield:** Blocks single-label names, local suffixes, private rDNS, non-`IN` classes, and private/LAN answer IPs (while preserving `0.0.0.0` and `::` for Pi-hole NULL ad-blocking).
- **Secrets at rest:** Runtime secrets, OAuth/Discord/ACME credentials, MFA secrets, and device tokens are encrypted with AES-256-GCM; passwords use Argon2id.
- **Authentication:** Mandatory Passkey/WebAuthn or TOTP MFA with single-use recovery codes, CSRF protection, and strict security headers.
- **Hardened container:** Runs non-root (`1000:1000`) with minimal Alpine runtime and supports read-only root filesystems.
