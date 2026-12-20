# fake-oidc

A lightweight OpenID Connect (OIDC) Identity Provider for automated testing environments.

It implements the OAuth2/OIDC Authorization Code Flow (with PKCE) so E2E tests can authenticate and validate JWTs exactly as they would against a real provider (Auth0, Azure AD, Cognito, Keycloak, Okta, ...) — without any external dependency, database, or login UI. All state is kept in memory.

**This is not a production identity provider.** There is no password auth, no consent screen, no client secrets, no refresh tokens, no session management. The only "login" step is picking which configured test identity to sign in as. See [`docs/PRD.md`](docs/PRD.md) for the full spec.

## Quick start

```bash
docker compose up
```

This builds the image and starts the provider on `http://localhost:5000`, preconfigured with two test users (`admin`, `user`) and one client (`frontend`) — see [`docker-compose.yml`](docker-compose.yml).

Check it's alive:

```bash
curl http://localhost:5000/.well-known/openid-configuration
```

## How authentication works

`GET /authorize` renders a bare-bones login screen listing every configured user (`OIDC_USERS`) as a button — no password, no consent, no anything. Clicking one submits to `GET /authorize/select`, which mints the code for that identity and redirects back to the client:

```
Frontend
    ↓
GET /authorize?...
    ↓
200 HTML: pick a user
    ↓
GET /authorize/select?...&user=admin
    ↓
302 redirect with code
    ↓
POST /token
    ↓
JWT returned (access_token + id_token)
    ↓
Backend validates JWT via /.well-known/jwks.json
```

## Endpoints

| Endpoint | Description |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC discovery metadata |
| `GET /.well-known/jwks.json` | Public RSA key (JWKS) used to verify tokens |
| `GET /authorize` | Authorization endpoint — renders the identity-selection login screen |
| `GET /authorize/select` | Completes the flow for the chosen identity — issues an authorization code |
| `POST /token` | Token endpoint — exchanges a code for tokens |
| `GET /oidc/v1/userinfo` | UserInfo endpoint — returns profile claims for the access token's user |
| `GET /oidc/v1/end_session` | RP-initiated logout — validates and redirects to `post_logout_redirect_uri` (no session to invalidate) |
| `GET /health` | Liveness check |

### `GET /authorize`

Query params: `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`.

`client_id` must be a configured client, and `redirect_uri` must be one of that client's registered `redirectUris`, or the request is rejected with `400`. On success it returns a `200` HTML page listing every configured user (`OIDC_USERS`) as a button; clicking one submits a `GET` to `/authorize/select` with the same params plus `user=<key>`.

### `GET /authorize/select`

Same query params as `/authorize`, plus `user` (the `key` of the chosen `OIDC_USERS` entry). Re-validates `client_id`/`redirect_uri`, then redirects to `redirect_uri` with `?code=...&state=...`. An unknown `user` redirects with `?error=access_denied`.

### `POST /token`

Form-encoded body: `grant_type=authorization_code`, `code`, `client_id`, `redirect_uri`, `code_verifier` (required only if the `/authorize` call included a `code_challenge`).

Codes are single-use and short-lived. A failed exchange (bad PKCE verifier, mismatched client/redirect) does **not** burn the code — you can retry with the correct verifier. A successful exchange does burn it; replaying it afterward returns `400 invalid_grant`.

Returns:

```json
{
  "access_token": "...",
  "id_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

Both tokens are RS256-signed and carry `sub`, `iss`, `aud`, `iat`, `exp` (the `id_token` also carries `nonce` if one was supplied), the user's `roles` as an array, and the user's extra `claims` (see [Extra claims](#extra-claims)) — no profile info. Fetch that from `/oidc/v1/userinfo`.

### `GET /oidc/v1/userinfo`

Requires `Authorization: Bearer <access_token>`. Validates the token's signature/issuer/expiry, looks up the configured user matching its `sub`, and returns:

```json
{
  "sub": "admin-user",
  "name": "Admin User",
  "given_name": "Admin",
  "family_name": "User",
  "email": "admin@test.local",
  "email_verified": true
}
```

`given_name`/`family_name` are derived by splitting `name` on the first space. Returns `401` if the token is missing, invalid/expired, or its `sub` doesn't match a configured user.

### `GET /oidc/v1/end_session`

fake-oidc has no server-side session, so this is a stub: it exists only so real OIDC client libraries (which call an end-session endpoint on logout) have somewhere to send that request instead of 404ing.

Query params: `id_token_hint`, `post_logout_redirect_uri`, `state`, `client_id`.

- If `post_logout_redirect_uri` is omitted, returns `200 { "status": "logged_out" }`.
- Otherwise resolves the client from `client_id`, or from `id_token_hint`'s `aud` claim (signature must validate against the provider's key; expiry is not checked, since logout often happens after the ID token expires), and requires `post_logout_redirect_uri` to be in that client's registered `postLogoutRedirectUris` — same anti-open-redirect check `/authorize` does for `redirect_uri`. Unknown client or unregistered URI returns `400`.
- On success, redirects to `post_logout_redirect_uri` (with `state` appended, if supplied).

## Full example with curl

Using the default `docker-compose.yml` config (client `frontend`, user `admin`):

```bash
# 1. Generate a PKCE pair (S256)
VERIFIER=$(python3 -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())")
CHALLENGE=$(python3 -c "import base64,hashlib,sys;v=sys.argv[1];print(base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode())" "$VERIFIER")

# 2. Hit /authorize/select as the admin user, follow the redirect to grab the code
# (in a real browser flow, GET /authorize renders a login screen and this is what
# clicking the "admin" button submits)
REDIRECT=$(curl -s -o /dev/null -w '%{redirect_url}' \
  "http://localhost:5000/authorize/select?response_type=code&client_id=frontend&redirect_uri=http://localhost:3000/callback&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256&user=admin")
CODE=$(echo "$REDIRECT" | sed -n 's/.*code=\([^&]*\).*/\1/p')

# 3. Exchange the code for tokens
TOKENS=$(curl -s -X POST http://localhost:5000/token \
  -d "grant_type=authorization_code" \
  -d "code=$CODE" \
  -d "client_id=frontend" \
  -d "redirect_uri=http://localhost:3000/callback" \
  -d "code_verifier=$VERIFIER")
echo "$TOKENS"

# 4. Fetch profile claims for the access token's user
ACCESS_TOKEN=$(echo "$TOKENS" | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s http://localhost:5000/oidc/v1/userinfo -H "Authorization: Bearer $ACCESS_TOKEN"
```

`code_challenge`/`code_verifier` are optional — omit them for clients that don't do PKCE.

## Configuration

Everything is configured through environment variables. No config files, no database.

| Variable | Required | Description |
|---|---|---|
| `OIDC_ISSUER` | no (default `http://localhost:5000`) | Issuer URL, used as `iss` claim and to build discovery URLs |
| `OIDC_GENERATE_KEY` | no (default `true`) | Auto-generate an ephemeral RSA key pair on startup |
| `OIDC_PRIVATE_KEY` | no | PEM-encoded RSA private key to sign tokens with, instead of generating one. Takes precedence over `OIDC_GENERATE_KEY` |
| `OIDC_CLIENTS` | yes | JSON array of clients: `[{"clientId":"...","redirectUris":["..."],"postLogoutRedirectUris":["..."]}]` (`postLogoutRedirectUris` is optional, only needed for `/oidc/v1/end_session`) |
| `OIDC_USERS` | yes | JSON array of users: `[{"key":"...","sub":"...","email":"...","name":"...","roles":["..."],"claims":{...}}]` — every entry is listed as a choice on the login screen; `claims` is optional (see [Extra claims](#extra-claims)) |
| `OIDC_TOKEN_LIFETIME_SECONDS` | no (default `3600`) | Access/ID token lifetime |

Example (matches [`docker-compose.yml`](docker-compose.yml)):

```bash
export OIDC_ISSUER="http://localhost:5000"
export OIDC_CLIENTS='[{"clientId":"frontend","redirectUris":["http://localhost:3000/callback"]}]'
export OIDC_USERS='[
  {"key":"admin","sub":"admin-user","email":"admin@test.local","name":"Admin User","roles":["admin"]},
  {"key":"user","sub":"normal-user","email":"user@test.local","name":"Normal User","roles":["user"]}
]'
```

### Extra claims

A user's optional `claims` object goes into both tokens as written, keeping each value's JSON type (string, number, boolean, array or object). Use it to reproduce your real provider's claim names and shapes, so the app under test runs its production authorization code unchanged:

```bash
export OIDC_USERS='[{"key":"member","sub":"member-user","email":"member@test.local","name":"Member User",
  "claims":{"org_id":"org-1","https://example.com/roles":{"student":{"org-1":"example.com"}}}}]'
```

`claims` cannot set a claim fake-oidc sets itself (`sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `nonce`, `roles`): the provider refuses to start, naming the user and the claim. `/oidc/v1/userinfo` does not return them.

If `OIDC_PRIVATE_KEY` is passed through a `.env` file or CI secret where newlines get escaped, `\n` sequences are unescaped automatically before the PEM is parsed.

## Running without Docker

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
cd src/FakeOidc
export OIDC_CLIENTS='[{"clientId":"frontend","redirectUris":["http://localhost:3000/callback"]}]'
export OIDC_USERS='[{"key":"admin","sub":"admin-user","email":"admin@test.local","name":"Admin User","roles":["admin"]}]'
export ASPNETCORE_URLS="http://localhost:5000"
dotnet run
```

## Running the tests

The test suite (`tests/FakeOidc.Tests`) is a set of `WebApplicationFactory`-based integration tests that boot the app in-process and drive it purely over HTTP — the same authorize → token → JWKS flow covered in the examples above, plus PKCE variants, single-use/replay behavior, and validation error cases.

```bash
dotnet test
```

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `dotnet test` on every push and pull request against `main`. On push to `main`, once tests pass, it builds and publishes the image to GHCR:

```bash
docker pull ghcr.io/ne2-studio/fake-oidc:latest
```
