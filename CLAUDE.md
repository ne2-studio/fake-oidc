# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`fake-oidc` is a lightweight OpenID Connect Identity Provider for automated testing environments (E2E tests against Auth0/Azure AD/Cognito/Keycloak/Okta-shaped apps). It implements the OAuth2/OIDC Authorization Code Flow with PKCE, entirely in memory, with no login UI, password auth, consent screen, client secrets, refresh tokens, or session management. See `docs/PRD.md` for the full spec and non-goals — check it before adding any feature that looks like real-IdP functionality (that's likely explicitly out of scope).

## Commands

```bash
# Run the app locally (requires .NET 10 SDK)
cd src/FakeOidc
export OIDC_CLIENTS='[{"clientId":"frontend","redirectUris":["http://localhost:3000/callback"]}]'
export OIDC_USERS='[{"key":"admin","sub":"admin-user","email":"admin@test.local","name":"Admin User","roles":["admin"]}]'
export ASPNETCORE_URLS="http://localhost:5000"
dotnet run

# Run via Docker (preconfigured with two users and one client)
docker compose up

# Build
dotnet build

# Run the full test suite
dotnet test

# Run a single test class or method
dotnet test --filter "FullyQualifiedName~AuthorizationCodeFlowTests"
dotnet test --filter "FullyQualifiedName~AuthorizationCodeFlowTests.MethodName"
```

There is one solution file, `FakeOidc.slnx`, with two projects: `src/FakeOidc` (the app) and `tests/FakeOidc.Tests` (integration tests).

## Architecture

**Everything is configured through environment variables** (`OIDC_ISSUER`, `OIDC_CLIENTS`, `OIDC_USERS`, `OIDC_PRIVATE_KEY`, `OIDC_GENERATE_KEY`, `OIDC_TOKEN_LIFETIME_SECONDS`) — no config files, no database. `Program.cs` builds `OidcOptions` from `IConfiguration` in a standalone `BuildOidcOptions` function, registered lazily as a singleton so `WebApplicationFactory` config overrides in tests still take effect. `OIDC_CLIENTS`/`OIDC_USERS` are JSON arrays deserialized into `OidcClient`/`OidcUser` lists.

**Request flow** (minimal-API style, one static `Map*Endpoints` extension class per concern in `src/FakeOidc/Endpoints/`):
1. `GET /authorize` (`AuthorizeEndpoints`) validates `client_id`/`redirect_uri` against configured clients, then renders a bare-bones HTML login screen listing every configured `OIDC_USERS` entry as a button (no password, no consent). The button submits `GET /authorize/select` with the original params plus `user=<key>`.
2. `GET /authorize/select` (`AuthorizeEndpoints`) re-validates `client_id`/`redirect_uri`, resolves the user by the `user` key (redirecting with `error=access_denied` if unknown), mints a one-time authorization code, and stores it in `AuthorizationCodeStore` (in-memory `ConcurrentDictionary`) before redirecting with `?code=...&state=...`.
3. `POST /token` (`TokenEndpoints`) validates the code (client/redirect match, PKCE verifier against the stored `code_challenge`), and **only after every check passes** consumes the code via `AuthorizationCodeStore.Consume` — a failed PKCE check does not burn the code, so a retry with the correct verifier still works. It then calls `TokenService.IssueTokens` to mint the access/ID token pair.
4. `GET /oidc/v1/userinfo` (`UserInfoEndpoints`) validates the `Authorization: Bearer` access token's signature/issuer/expiry (using the same `SigningKeyProvider` key), resolves the configured user by the token's `sub`, and returns `sub`/`name`/`given_name`/`family_name`/`email`/`email_verified` (`given_name`/`family_name` are derived by splitting `name` on the first space). Returns `401` for a missing/invalid token or an unrecognized `sub`.
5. `GET /.well-known/openid-configuration` and `GET /.well-known/jwks.json` (`DiscoveryEndpoints`) expose standard OIDC discovery metadata and the RSA public key as a JWK, keyed by `SigningKeyProvider.KeyId` (derived from a SHA-256 hash of the public key).

`SigningKeyProvider` holds the RSA key pair used for signing: it imports `OIDC_PRIVATE_KEY` if given (auto-unescaping literal `\n` sequences, which env-var/CI secret pipelines often introduce), otherwise generates an ephemeral key if `OIDC_GENERATE_KEY` is true (the default), and throws on startup otherwise.

Tokens are RS256-signed JWTs carrying only `sub`, plus standard `iss`/`aud`/`iat`/`exp` (and `nonce` on the ID token, if one was supplied at `/authorize`); both tokens additionally carry `roles` (always a JSON array) and the user's optional `claims` object from its `OIDC_USERS` entry, each value with its JSON shape; `BuildOidcOptions` refuses to start if `claims` names a claim `TokenService.ReservedClaims` sets itself. Other profile claims (`name`, `email`, ...) are never embedded in either JWT and are only exposed via `/oidc/v1/userinfo`.

## Testing approach

`tests/FakeOidc.Tests` is entirely `WebApplicationFactory`-based integration tests that boot the real app in-process and drive it over HTTP — no mocking of internals. `Infrastructure/FakeOidcFactory.cs` boots the app with a default client/user config matching production shape, and exposes `WithSettings(...)` to layer per-test `OIDC_*` overrides on top of those defaults. `Infrastructure/AuthorizeHelper.cs` and `Infrastructure/Pkce.cs` wrap the authorize→PKCE→token round trip so individual tests stay declarative. When adding new endpoint behavior, follow this pattern rather than introducing unit-level mocks.

## CI/CD

`.github/workflows/ci.yml` runs `dotnet test` on every push/PR to `main`. On push to `main`, after tests pass, it builds and publishes the image to `ghcr.io/ne2-studio/fake-oidc`.
