using System.IdentityModel.Tokens.Jwt;
using FakeOidc.Options;
using FakeOidc.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Endpoints;

// fake-oidc has no server-side session to invalidate, so RP-initiated logout is a
// no-op here: it only validates post_logout_redirect_uri against the client's
// registered list (same anti-open-redirect check /authorize does for redirect_uri)
// and redirects. This exists so real OIDC client libraries have somewhere to send
// their end-session request without 404ing, matching providers like ZITADEL/Okta.
public static class LogoutEndpoints
{
    public static void MapLogoutEndpoints(this WebApplication app)
    {
        app.MapGet("/oidc/v1/end_session", (
            HttpRequest request,
            IOptions<OidcOptions> options,
            SigningKeyProvider keyProvider) =>
        {
            var query = request.Query;
            var postLogoutRedirectUri = query["post_logout_redirect_uri"].ToString();
            var state = query["state"].ToString();
            var clientId = query["client_id"].ToString();
            var idTokenHint = query["id_token_hint"].ToString();

            if (string.IsNullOrEmpty(postLogoutRedirectUri))
            {
                return Results.Ok(new { status = "logged_out" });
            }

            var opts = options.Value;

            if (string.IsNullOrEmpty(clientId) && !string.IsNullOrEmpty(idTokenHint))
            {
                clientId = TryGetAudience(idTokenHint, opts, keyProvider);
            }

            var client = opts.Clients.FirstOrDefault(c => c.ClientId == clientId);
            if (client is null || !client.PostLogoutRedirectUris.Contains(postLogoutRedirectUri))
            {
                return Results.BadRequest(new
                {
                    error = "invalid_request",
                    error_description = "post_logout_redirect_uri is not registered for this client."
                });
            }

            var target = string.IsNullOrEmpty(state)
                ? postLogoutRedirectUri
                : QueryHelpers.AddQueryString(postLogoutRedirectUri, "state", state);

            return Results.Redirect(target);
        });
    }

    // id_token_hint isn't required to still be unexpired (logout commonly happens
    // after the id_token has expired), so only its signature/issuer are checked —
    // that's enough to trust the aud claim as the client that requested logout.
    private static string? TryGetAudience(string idTokenHint, OidcOptions opts, SigningKeyProvider keyProvider)
    {
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var validationParameters = new TokenValidationParameters
        {
            ValidIssuer = opts.Issuer,
            ValidateAudience = false,
            IssuerSigningKey = new RsaSecurityKey(keyProvider.Rsa) { KeyId = keyProvider.KeyId },
            ValidateLifetime = false
        };

        try
        {
            handler.ValidateToken(idTokenHint, validationParameters, out var validatedToken);
            return ((JwtSecurityToken)validatedToken).Audiences.FirstOrDefault();
        }
        catch (Exception)
        {
            return null;
        }
    }
}
