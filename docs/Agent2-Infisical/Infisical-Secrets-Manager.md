# Infisical Secrets Manager (Agent2 PoC)

## Purpose
A self-hosted secrets manager was deployed on Agent2 to demonstrate centralized
secret storage instead of plaintext credentials sitting in `.env` files or
scripts across hosts.

## Deployment
- Self-hosted via Docker Compose (`infisical/infisical` backend + Postgres 14 +
  Redis), all three containers on an isolated `infisical` Docker network.
- Backend bound to `127.0.0.1:8080` only — not exposed to the host's public
  interface or the internet.
- Reachable only via SSH tunnel (`ssh -L 8080:127.0.0.1:8080 ...`) from an
  authorized admin machine.
- MFA enabled on the Infisical account.
- `ENCRYPTION_KEY` (used for secrets encryption at rest) kept off the VM —
  not stored in the Docker volume or any file an attacker with host access
  could read directly from the running container's mounted state.

## Why this matters for the PoC
Demonstrates a practical pattern for secret lifecycle management appropriate
to a small nonprofit's infrastructure: no public exposure, tunnel-only admin
access, MFA, and separation of the encryption key from the data it protects.

## Known gap
At the time of this PoC, `ENCRYPTION_KEY` and `AUTH_SECRET` should be
verified as rotated away from any default/template values before this is
used beyond a proof-of-concept.
