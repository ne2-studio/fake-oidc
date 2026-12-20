# PRD — Fake OIDC Provider

## Overview

Build a lightweight OpenID Connect (OIDC) Identity Provider intended exclusively for automated testing environments.

The goal is to provide a deterministic, self-contained authentication server that allows E2E tests to execute the complete OAuth2/OIDC Authorization Code Flow (with PKCE support) without depending on external providers such as Auth0, Azure AD, Cognito, Keycloak or Okta.

This service is not intended for production use.

---

## Goals

* Enable realistic E2E authentication flows.
* Allow frontend and backend applications to validate JWTs exactly as they would in production.
* Run as a standalone Docker container.
* Require zero external dependencies.
* Be fully configurable through environment variables.
* Support multiple predefined test users.
* Support multiple OIDC clients.
* Expose standard OIDC discovery endpoints.

---

## Non-Goals

The following features are explicitly out of scope:

* User registration
* User management UI
* Password authentication
* MFA
* Consent screens
* Social login
* Refresh tokens
* Token revocation
* Session management (there is no server-side session to invalidate — see the Logout Endpoint below, which is a stub that only validates and redirects)
* Database persistence

All state may remain in memory.

---

# Functional Requirements

## OIDC Discovery

Expose:

```http
GET /.well-known/openid-configuration
```

Returns standard OIDC metadata.

---

## JWKS Endpoint

Expose:

```http
GET /.well-known/jwks.json
```

Returns the public signing key.

JWTs must be signed using an asymmetric key pair.

Recommended:

```txt
RS256
```

---

## Authorization Endpoint

Expose:

```http
GET /authorize
```

Supports:

```txt
response_type=code
client_id
redirect_uri
scope
state
nonce
code_challenge
code_challenge_method
```

Behavior:

* Validate client_id
* Validate redirect_uri
* Render a bare identity-selection screen listing every configured user (no password, no consent)
* On selection (`GET /authorize/select?...&user=<key>`), generate an authorization code
* Associate code with the selected user
* Redirect back to client

Example:

```http
302
Location:
http://localhost:3000/callback
?code=abc123
&state=xyz
```

---

## Token Endpoint

Expose:

```http
POST /token
```

Supports:

```txt
grant_type=authorization_code
code
client_id
redirect_uri
code_verifier
```

Returns:

```json
{
  "access_token": "...",
  "id_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

---

## UserInfo Endpoint

Expose:

```http
GET /oidc/v1/userinfo
```

Requires:

```txt
Authorization: Bearer <access_token>
```

Validates the access token (signature, issuer, expiry) and returns profile claims for the matching configured user:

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

`given_name`/`family_name` are derived by splitting `name` on the first space. Returns `401` if the token is missing, invalid, expired, or its `sub` does not match a configured user.

---

## Logout Endpoint (RP-Initiated)

Expose:

```http
GET /oidc/v1/end_session
```

There is no server-side session to invalidate, so this is a stub: it exists purely so real OIDC client libraries have somewhere to send their end-session request without 404ing, matching providers like ZITADEL/Okta.

Supports:

```txt
id_token_hint
post_logout_redirect_uri
state
client_id
```

Behavior:

* If `post_logout_redirect_uri` is omitted, return `200 { "status": "logged_out" }`.
* Otherwise, resolve the client from `client_id`, or from `id_token_hint`'s `aud` claim (its signature must validate against the provider's key, but expiry is not checked — logout commonly happens after the ID token has expired).
* If the resolved client is unknown, or `post_logout_redirect_uri` is not in that client's registered `postLogoutRedirectUris`, return `400`.
* Otherwise redirect to `post_logout_redirect_uri` (with `state` appended, if supplied).

---

# Test User Selection

The provider selects the authenticated user through a minimal click-through identity screen — no password, no anything.

`GET /authorize` renders an HTML page listing every user from `OIDC_USERS`. Clicking one submits `GET /authorize/select` with the original authorize params plus `user=<key>`, which completes the redirect for that identity.

---

# JWT Requirements

Generated ID tokens must contain only:

```json
{
  "sub": "user-id",

  "iss": "http://fake-oidc",
  "aud": "my-client",

  "iat": 123,
  "exp": 456
}
```

Access tokens contain the same claims plus `roles`, taken verbatim from the user's `OIDC_USERS` entry:

```json
{
  "sub": "user-id",
  "roles": ["admin"],

  "iss": "http://fake-oidc",
  "aud": "my-client",

  "iat": 123,
  "exp": 456
}
```

Both tokens also carry `roles` and the user's optional `claims` (see Users below).

No other profile claims (`email`, `name`, ...) are embedded in either token. Clients that need them call `GET /oidc/v1/userinfo` with the access token.

---

# Configuration

The application must be completely configurable through environment variables.

No configuration files.

No database.

---

## Issuer

```env
OIDC_ISSUER=http://localhost:5000
```

---

## Signing Key

Support one of:

### Option A

PEM private key

```env
OIDC_PRIVATE_KEY=...
```

### Option B

Auto-generate on startup

```env
OIDC_GENERATE_KEY=true
```

Recommended default.

---

## Clients

Clients are defined as JSON.

Example:

```env
OIDC_CLIENTS=[
  {
    "clientId":"frontend",
    "redirectUris":[
      "http://localhost:3000/callback"
    ],
    "postLogoutRedirectUris":[
      "http://localhost:3000/logged-out"
    ]
  }
]
```

`postLogoutRedirectUris` is optional and only needed if the client calls `/oidc/v1/end_session` with a `post_logout_redirect_uri`.

---

## Users

Users are defined as JSON.

Example:

```env
OIDC_USERS=[
  {
    "key":"admin",
    "sub":"admin-user",
    "email":"admin@test.local",
    "name":"Admin User",
    "roles":["admin"]
  },
  {
    "key":"user",
    "sub":"normal-user",
    "email":"user@test.local",
    "name":"Normal User",
    "roles":["user"]
  }
]
```

A user may add a `claims` object: each entry goes into both tokens with its JSON value as written (string, number, boolean, array or object), so an app can be tested with its real provider's claim names and shapes. It cannot set `sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `nonce` or `roles`: the provider refuses to start.

---

## Token Lifetime

```env
OIDC_TOKEN_LIFETIME_SECONDS=3600
```

---

# In-Memory State

Authorization codes may be stored in memory.

Structure:

```txt
AuthorizationCode
 ├─ code
 ├─ clientId
 ├─ redirectUri
 ├─ user
 ├─ nonce
 ├─ codeChallenge
 ├─ expiresAt
```

No persistence required.

---

# Security Requirements

The objective is protocol compatibility, not production security.

Must validate:

* client_id
* redirect_uri
* authorization code expiry
* PKCE verifier

Need not implement:

* client secrets
* refresh tokens
* token revocation

---

# Technology Stack

* .NET 10
* ASP.NET Core Minimal APIs
* No database
* No external authentication frameworks
* Native Microsoft JWT libraries

---

# Docker

Provide:

```txt
Dockerfile
docker-compose.yml
```

Requirements:

```bash
docker compose up
```

must start a working provider.

---

# Example E2E Usage

```txt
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
JWT returned
    ↓
Backend validates JWT through JWKS
    ↓
GET /oidc/v1/userinfo (Bearer access_token)
    ↓
Profile claims returned
```

---

# Acceptance Criteria

* Discovery endpoint works.
* JWKS endpoint works.
* Authorization Code Flow works.
* PKCE validation works.
* JWT validation works from standard ASP.NET authentication middleware.
* UserInfo endpoint returns profile claims for a valid access token.
* Multiple users can be selected via the identity-selection screen.
* Multiple clients can be configured.
* Entire application is configured through environment variables.
* Runs locally and in CI through Docker without additional setup.
