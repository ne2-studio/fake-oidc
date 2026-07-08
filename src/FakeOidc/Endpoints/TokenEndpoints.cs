using System.Security.Cryptography;
using System.Text;
using FakeOidc.Services;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Endpoints;

public static class TokenEndpoints
{
    public static void MapTokenEndpoints(this WebApplication app)
    {
        app.MapPost("/token", async (
            HttpRequest request,
            AuthorizationCodeStore codeStore,
            TokenService tokenService) =>
        {
            if (!request.HasFormContentType)
            {
                return Results.BadRequest(new { error = "invalid_request", error_description = "Expected application/x-www-form-urlencoded body." });
            }

            var form = await request.ReadFormAsync();
            var grantType = form["grant_type"].ToString();
            var code = form["code"].ToString();
            var clientId = form["client_id"].ToString();
            var redirectUri = form["redirect_uri"].ToString();
            var codeVerifier = form["code_verifier"].ToString();

            if (grantType != "authorization_code")
            {
                return Results.BadRequest(new { error = "unsupported_grant_type" });
            }

            if (string.IsNullOrEmpty(code) || !codeStore.TryGet(code, out var entry) || entry is null)
            {
                return Results.BadRequest(new { error = "invalid_grant", error_description = "Authorization code is invalid, expired, or already used." });
            }

            if (entry.ClientId != clientId)
            {
                return Results.BadRequest(new { error = "invalid_grant", error_description = "client_id does not match authorization code." });
            }

            if (entry.RedirectUri != redirectUri)
            {
                return Results.BadRequest(new { error = "invalid_grant", error_description = "redirect_uri does not match authorization code." });
            }

            if (!string.IsNullOrEmpty(entry.CodeChallenge) &&
                (string.IsNullOrEmpty(codeVerifier) || !VerifyPkce(entry.CodeChallenge, entry.CodeChallengeMethod, codeVerifier)))
            {
                return Results.BadRequest(new { error = "invalid_grant", error_description = "PKCE verification failed." });
            }

            // Every check passed: consume the code now so it cannot be replayed.
            codeStore.Consume(code);
            var (accessToken, idToken, expiresIn) = tokenService.IssueTokens(entry.User, clientId, entry.Nonce);

            return Results.Ok(new
            {
                access_token = accessToken,
                id_token = idToken,
                token_type = "Bearer",
                expires_in = expiresIn
            });
        });
    }

    private static bool VerifyPkce(string codeChallenge, string? method, string codeVerifier)
    {
        if (string.Equals(method, "plain", StringComparison.OrdinalIgnoreCase))
        {
            return codeChallenge == codeVerifier;
        }

        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        var computed = Base64UrlEncoder.Encode(hash);
        return codeChallenge == computed;
    }
}
