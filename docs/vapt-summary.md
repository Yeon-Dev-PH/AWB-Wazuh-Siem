# VAPT Engagement Summary

**Methodology:** PTES / OWASP WSTG / NIST SP 800-115
**Scope:** Agent1 (full test — Odoo 17 + PostgreSQL), Wazuh Manager
(passive/light checks only). Agent2 was out of scope.
**Tools used:** nmap, whatweb, testssl, nikto, gobuster, OWASP ZAP, sqlmap,
manual Odoo JSON-RPC probing.

> The full technical report (exact payloads, screenshots, and live
> endpoint details) is maintained privately and is available on request.
> This summary intentionally omits exploitation specifics and real
> hostnames/IPs, consistent with responsible disclosure practice for an
> environment that remains in active use.

## Findings

| ID | Finding | Severity |
|---|---|---|
| F-01 | Default demo account left active, publicly reachable, with full read/write/delete on business records | **Critical** |
| F-02 | Reverse proxy not forwarding real client IP — downstream alerting attributed traffic to the proxy, not the actual source | Medium |
| F-03 | Overly permissive CORS policy on static assets | Low |
| F-04 | Sensitive account info disclosed via the F-01 session | Low |
| F-05 | Session cookies missing `Secure`/`HttpOnly`/`SameSite` flags | Low |
| F-06 | Weak/missing Content-Security-Policy | Info |
| F-07 | TLS config still permits a legacy cipher suite | Info |

**Overall risk rating:** High (driven by F-01)

## Remediation Status
- F-01 — deactivated within 24–48 hours of discovery
- F-02 / F-03 / F-05 — short-term remediation (1–2 weeks)
- F-04 / F-06 / F-07 — long-term hardening backlog

## Notable Operational Finding
Testing was interrupted twice by the SIEM's own active-response auto-ban
rule triggering on the scan traffic itself — active-response had to be
temporarily disabled to complete testing. This is itself a positive
data point: it demonstrates the deployed defense actually responds to
real attack-pattern traffic in practice, not just in theory.

Two scanner-flagged issues (potential SQLi/XSS on a public-facing endpoint)
were manually verified as false positives and are not included above.
