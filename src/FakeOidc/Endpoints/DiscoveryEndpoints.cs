using FakeOidc.Options;
using FakeOidc.Services;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Endpoints;

public static class DiscoveryEndpoints
{
    public static void MapDiscoveryEndpoints(this WebApplication app)
    {
        app.MapGet("/.well-known/openid-configuration", (IOptions<OidcOptions> options) =>
        {
            var issuer = options.Value.Issuer.TrimEnd('/');

            return Results.Ok(new
            {
                issuer,
                authorization_endpoint = $"{issuer}/authorize",
                token_endpoint = $"{issuer}/token",
                userinfo_endpoint = $"{issuer}/oidc/v1/userinfo",
                end_session_endpoint = $"{issuer}/oidc/v1/end_session",
                jwks_uri = $"{issuer}/.well-known/jwks.json",
                response_types_supported = new[] { "code" },
                subject_types_supported = new[] { "public" },
                id_token_signing_alg_values_supported = new[] { "RS256" },
                scopes_supported = new[] { "openid", "profile", "email" },
                token_endpoint_auth_methods_supported = new[] { "none" },
                claims_supported = new[] { "sub", "iss", "aud", "iat", "exp", "name", "given_name", "family_name", "email", "email_verified" },
                code_challenge_methods_supported = new[] { "S256", "plain" },
                grant_types_supported = new[] { "authorization_code" }
            });
        });

        app.MapGet("/.well-known/jwks.json", (SigningKeyProvider keyProvider) =>
        {
            // Export public parameters only — never expose the private key material.
            var parameters = keyProvider.Rsa.ExportParameters(includePrivateParameters: false);

            var jwk = new
            {
                kty = "RSA",
                use = "sig",
                alg = SecurityAlgorithms.RsaSha256,
                kid = keyProvider.KeyId,
                n = Base64UrlEncoder.Encode(parameters.Modulus),
                e = Base64UrlEncoder.Encode(parameters.Exponent)
            };

            return Results.Ok(new { keys = new[] { jwk } });
        });
    }
}
