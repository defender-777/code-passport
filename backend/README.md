# Code Passport API

FastAPI service for artifact records, approval workflow, and provenance passports.

## Local setup

```bash
cd backend
python -m pip install -r requirements-dev.txt
cp .env.example .env
# Set AUTH_SECRET_KEY to a unique random value of at least 32 characters.
alembic upgrade head
uvicorn app.main:app --reload
```

The development database defaults to SQLite. Use a persistent database URL for deployments. Never commit `.env` or production secrets.

## Authentication and roles

- `POST /api/auth/register`: public self-registration; always creates a standard `user`. Role assignment is not accepted.
- `POST /api/auth/login`: verifies the password hash and returns a short-lived JWT access token.
- Send the token as `Authorization: Bearer <access_token>`.
- Passwords are hashed with PBKDF2-HMAC-SHA256 using 600,000 iterations and a unique random salt. JWTs use HS256, an issuer claim, and a 30-minute default expiry.
- Roles: `user`, `reviewer`, `admin`. Role authorization is resolved from the database on every request; a role claim in a token cannot grant privileges.
- Provision reviewer/admin accounts only from a trusted shell: `python -m app.security_cli --email reviewer@example.com --username reviewer --role reviewer`. The password is prompted securely and is not accepted as a command-line argument.

## Authorization policy

- Artifact creation requires authentication and records the owner.
- Standard users can list and retrieve only their own artifacts and passports.
- Reviewers/admins can inspect artifacts for review.
- Only reviewers/admins can approve/reject and read approval audit logs.
- A reviewer/admin cannot approve or reject their own artifact.
- Approval decisions are recorded with reviewer identity, decision, optional reason, and timestamp. No API update/delete operation is exposed for audit records.
- Artifact and passport endpoints are not public. Health and authentication endpoints remain public.

## Security configuration

Set a unique `AUTH_SECRET_KEY` of at least 32 characters in every environment. Production startup rejects the development placeholder. Use HTTPS in production, protect secrets with the deployment secret manager, set exact CORS origins, and add rate limiting and account recovery controls before public launch. JWT access tokens are short-lived; refresh-token rotation and logout/revocation are not implemented in this milestone.

## Tests

```bash
python -m pytest
```
