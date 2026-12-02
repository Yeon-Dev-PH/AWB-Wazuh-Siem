# Vulnerability Assessment & Penetration Testing (VAPT)

A sanitized summary of a Vulnerability Assessment and Penetration Testing
engagement conducted in November 2026 against an Odoo-based ERP application
and its associated Wazuh SIEM infrastructure.

The assessment focused on identifying security weaknesses, validating
potential vulnerabilities, evaluating security monitoring coverage, and
providing remediation recommendations.

## Assessment Summary

The engagement identified 7 findings across the assessed environment:

- **1 Critical** — Default application credentials allowed excessive
  access to sensitive business records.
- **0 High**
- **1 Medium** — Incorrect client IP attribution in application logs.
- **3 Low** — CORS misconfiguration, administrator information disclosure,
  and missing session cookie security attributes.
- **2 Informational** — Weak Content Security Policy and legacy TLS cipher
  suite support.

Overall risk was rated **High**, primarily due to the critical
authentication and access-control finding.

## Scope

The assessment covered two primary components:

- **ERP Application** — Odoo-based enterprise resource planning
  application and its associated database.
- **SIEM Infrastructure** — Wazuh security monitoring and log management
  environment.

The ERP application underwent a full authorized assessment, while the
Wazuh infrastructure was subjected to restricted, passive security checks
to preserve monitoring availability.

## Methodology

The assessment followed established security testing methodologies:

- PTES — Penetration Testing Execution Standard.
- OWASP WSTG — Web Security Testing Guide.
- NIST SP 800-115 — Technical Guide to Information Security Testing
  and Assessment.

Testing activities included:

- Network and service enumeration.
- Technology and TLS configuration review.
- Automated vulnerability scanning.
- Manual web application security testing.
- Controlled authentication and access-control testing.
- Security event and Wazuh alert correlation.
- Finding documentation and remediation planning.

## Tools Used

- Nmap
- WhatWeb
- testssl.sh
- OWASP ZAP
- Nikto
- Gobuster
- sqlmap
- curl
- Wazuh SIEM

## Key Findings

| ID | Finding | Severity |
|---|---|---|
| F-01 | Default credentials and excessive application permissions | Critical |
| F-02 | Incorrect client IP attribution in application logs | Medium |
| F-03 | Overly permissive CORS configuration | Low |
| F-04 | Administrator account information disclosure | Low |
| F-05 | Missing session cookie security attributes | Low |
| F-06 | Weak or inconsistent Content Security Policy | Informational |
| F-07 | Legacy TLS CBC cipher suite support | Informational |

## Remediation Priorities

- **Immediate:** Disable unused default accounts and review application
  permissions.
- **Short-term:** Correct reverse proxy IP forwarding, restrict CORS
  policies, and strengthen session cookie security.
- **Long-term:** Restrict sensitive user information, improve CSP
  configuration, and remove obsolete TLS cipher suites.

## SIEM Security Assessment

The Wazuh environment demonstrated a strong security posture within the
restricted testing scope.

Security events generated during the assessment were reviewed to evaluate
monitoring visibility and detection coverage, including authentication
failures and network scanning activity.

No exploitable vulnerabilities were identified within the limited
assessment performed against the SIEM infrastructure.

## Conclusion

The assessment identified several security weaknesses, with the critical
application authentication and authorization issue representing the
highest risk.

Additional findings highlighted opportunities to improve application
logging, access controls, session management, browser security policies,
and TLS configuration.

The results provided a prioritized remediation roadmap to strengthen
application security and improve the overall infrastructure security
posture.

## Disclaimer

This repository contains a sanitized portfolio summary of an internal
security assessment.

Company identifiers, infrastructure addresses, hostnames, credentials,
personal information, customer records, and sensitive exploitation
evidence have been excluded.

The original assessment report is confidential and is not included
in this repository.

Findings and severity ratings reflect the assessment at the time of
testing and should not be interpreted as confirmation of their current
status.

**Category:** Cybersecurity / Vulnerability Assessment / Penetration Testing  
**Assessment Period:** November 2026
