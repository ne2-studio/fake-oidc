using FakeOidc.Models;
using FakeOidc.Options;
using FakeOidc.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace FakeOidc.Endpoints;

public static class AuthorizeEndpoints
{
    public static void MapAuthorizeEndpoints(this WebApplication app)
    {
        app.MapGet("/authorize", (
            HttpRequest request,
            IOptions<OidcOptions> options,
            AuthorizationCodeStore codeStore) =>
        {
            var query = request.Query;
            var responseType = query["response_type"].ToString();
            var clientId = query["client_id"].ToString();
            var redirectUri = query["redirect_uri"].ToString();
            var state = query["state"].ToString();
            var nonce = query["nonce"].ToString();
            var codeChallenge = query["code_challenge"].ToString();
            var codeChallengeMethod = query["code_challenge_method"].ToString();
            var loginHint = query["login_hint"].ToString();

            var opts = options.Value;

            // client_id and redirect_uri must be validated before we trust a redirect target.
            var client = opts.Clients.FirstOrDefault(c => c.ClientId == clientId);
            if (client is null)
            {
                return Results.BadRequest(new { error = "invalid_client", error_description = "Unknown client_id." });
            }

            if (string.IsNullOrEmpty(redirectUri) || !client.RedirectUris.Contains(redirectUri))
            {
                return Results.BadRequest(new { error = "invalid_request", error_description = "redirect_uri is not registered for this client." });
            }

            if (responseType != "code")
            {
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
                {
                    ["error"] = "unsupported_response_type",
                    ["state"] = state
                }));
            }

            var userKey = !string.IsNullOrEmpty(loginHint) ? loginHint : opts.DefaultUser;
            var user = opts.Users.FirstOrDefault(u => u.Key == userKey);
            if (user is null)
            {
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
                {
                    ["error"] = "access_denied",
                    ["error_description"] = "No matching user for login_hint or default user.",
                    ["state"] = state
                }));
            }

            var code = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
            codeStore.Add(new AuthorizationCodeEntry
            {
                Code = code,
                ClientId = clientId,
                RedirectUri = redirectUri,
                User = user,
                Nonce = string.IsNullOrEmpty(nonce) ? null : nonce,
                CodeChallenge = string.IsNullOrEmpty(codeChallenge) ? null : codeChallenge,
                CodeChallengeMethod = string.IsNullOrEmpty(codeChallengeMethod) ? "plain" : codeChallengeMethod,
                ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(opts.AuthorizationCodeLifetimeSeconds)
            });

            return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
            {
                ["code"] = code,
                ["state"] = state
            }));
        });
    }

    private static string BuildRedirect(string redirectUri, Dictionary<string, string?> parameters)
    {
        var present = parameters
            .Where(kv => !string.IsNullOrEmpty(kv.Value))
            .ToDictionary(kv => kv.Key, kv => kv.Value);

        return QueryHelpers.AddQueryString(redirectUri, present!);
    }
}
