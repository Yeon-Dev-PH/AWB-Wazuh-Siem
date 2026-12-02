# Odoo Hardening (Agent1)

Hardening measures applied to the Odoo deployment on Agent1, complementing
the detection rules in `wazuh-config/local_rules.xml` (brute force, SQLi,
RCE, exposed DB manager, IDOR, weak/default credentials, after-hours and
untrusted-IP admin logins, exfiltration, privilege escalation).

> **To confirm/fill in:** check off and correct each item below against
> what's actually configured — this draft reflects standard practice tied
> to the rules already written, not a verified line-by-line audit of
> `odoo.conf`.

## Applied

- [ ] Database manager disabled in production (`list_db = False`),
      `/web/database/manager` not reachable publicly — pairs with rule
      100271 (exposed DB manager endpoint).
- [ ] Strong, rotated `admin_passwd` in `odoo.conf` (master password, not
      a per-user password).
- [ ] Running behind nginx reverse proxy with `proxy_mode = True` so Odoo
      sees the real client IP for logging/rules.
- [ ] TLS terminated at nginx; Odoo itself not directly exposed on 8069
      to the public internet — only reachable from nginx (loopback or
      internal network).
- [ ] Firewall restricts direct access to Odoo's port(s) to nginx/local
      only (GCP firewall + UFW, same two-layer pattern as the rest of the
      stack — see `docs/firewall.md`).
- [ ] Rate limiting on login/auth endpoints at the nginx layer — pairs
      with rules 100279–100280 (nginx rate-limiting).
- [ ] Demo data / test database disabled in production.
- [ ] Default admin credentials changed on first boot (the scenario rule
      100260 is built to catch, if someone reverts this).

## Detection coverage (already in `local_rules.xml`)

| Rule ID | Covers |
|---|---|
| 100201 | Brute-force login attempts |
| 100250 | SQL injection patterns |
| 100260 | Weak/default credential login |
| 100270 | Remote code execution attempt |
| 100271 | Exposed DB manager endpoint access |
| 100272 | IDOR (insecure direct object reference) |
| 100281 | Data exfiltration pattern |
| 100282 | Privilege escalation attempt |
| 100290 | Admin login from outside trusted IP |
| 100291 | After-hours admin login |

## Known gaps

- Odoo application-level hardening (module permissions, record rules,
  2FA for admin accounts) not yet verified as part of this PoC — flag as
  a follow-up for a production rollout.
