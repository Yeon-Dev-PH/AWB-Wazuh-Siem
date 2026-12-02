# Infisical Secrets Manager (Agent2 PoC)

This folder contains the sanitized deployment files for the self-hosted
Infisical instance running on Agent2, used as a PoC for centralized secrets
management instead of plaintext credentials scattered across hosts.

See [`docs/infisical-secrets-manager.md`](../docs/infisical-secrets-manager.md)
for the full write-up (purpose, access model, known gaps).

## Files

- `docker-compose.prod.yml` — the real Compose file used to stand up
  Infisical (backend + Postgres + Redis), safe to copy as-is (no secrets).
- `.env.example` — template for the required environment variables. **Never
  use the placeholder values** — generate your own:

```bash
openssl rand -hex 16     # ENCRYPTION_KEY
openssl rand -base64 32  # AUTH_SECRET
```

## Deployment notes

- Backend is bound to `127.0.0.1:8080` only — not exposed publicly.
- Access is via SSH tunnel from an authorized admin machine:
  ```bash
  ssh -L 8080:127.0.0.1:8080 <user>@<agent2-host>
  ```
  then open `http://localhost:8080` locally.
- MFA is enabled on the Infisical account.
- `ENCRYPTION_KEY` is kept off the VM / out of version control — it must
  never match the sample value shown in Infisical's own default template.

## Standing it up fresh

```bash
cp .env.example .env
# edit .env with your own generated ENCRYPTION_KEY, AUTH_SECRET, POSTGRES_PASSWORD
docker compose -f docker-compose.prod.yml up -d
```
