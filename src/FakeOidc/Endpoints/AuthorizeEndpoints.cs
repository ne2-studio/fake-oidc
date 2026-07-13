using System.Net;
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
            IOptions<OidcOptions> options) =>
        {
            var query = request.Query;
            var responseType = query["response_type"].ToString();
            var clientId = query["client_id"].ToString();
            var redirectUri = query["redirect_uri"].ToString();
            var state = query["state"].ToString();
            var nonce = query["nonce"].ToString();
            var codeChallenge = query["code_challenge"].ToString();
            var codeChallengeMethod = query["code_challenge_method"].ToString();

            var opts = options.Value;

            var clientError = ValidateClient(opts, clientId, redirectUri);
            if (clientError is not null)
            {
                return clientError;
            }

            if (responseType != "code")
            {
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
                {
                    ["error"] = "unsupported_response_type",
                    ["state"] = state
                }));
            }

            var html = RenderLoginPage(opts.Users, new Dictionary<string, string?>
            {
                ["response_type"] = responseType,
                ["client_id"] = clientId,
                ["redirect_uri"] = redirectUri,
                ["state"] = state,
                ["nonce"] = nonce,
                ["code_challenge"] = codeChallenge,
                ["code_challenge_method"] = codeChallengeMethod
            });

            return Results.Content(html, "text/html");
        });

        // The target of the login screen's form submit: mints the code for whichever
        // identity the user clicked and completes the redirect back to the client.
        app.MapGet("/authorize/select", (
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
            var userKey = query["user"].ToString();

            var opts = options.Value;

            var clientError = ValidateClient(opts, clientId, redirectUri);
            if (clientError is not null)
            {
                return clientError;
            }

            if (responseType != "code")
            {
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
                {
                    ["error"] = "unsupported_response_type",
                    ["state"] = state
                }));
            }

            var user = opts.Users.FirstOrDefault(u => u.Key == userKey);
            if (user is null)
            {
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string?>
                {
                    ["error"] = "access_denied",
                    ["error_description"] = "No matching user for the selected identity.",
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

    // client_id and redirect_uri must be validated before we trust a redirect target.
    private static IResult? ValidateClient(OidcOptions opts, string clientId, string redirectUri)
    {
        var client = opts.Clients.FirstOrDefault(c => c.ClientId == clientId);
        if (client is null)
        {
            return Results.BadRequest(new { error = "invalid_client", error_description = "Unknown client_id." });
        }

        if (string.IsNullOrEmpty(redirectUri) || !client.RedirectUris.Contains(redirectUri))
        {
            return Results.BadRequest(new { error = "invalid_request", error_description = "redirect_uri is not registered for this client." });
        }

        return null;
    }

    // Plain (non-interpolated) raw strings so the embedded CSS braces don't need escaping.
    private const string LoginPageHead = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>fake-oidc sign in</title>
            <style>
                body { font-family: system-ui, sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; background: #f4f4f5; }
                form { background: #fff; padding: 2rem; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,0.1); display: flex; flex-direction: column; gap: 0.75rem; min-width: 260px; }
                h1 { font-size: 1.1rem; margin: 0 0 0.5rem; }
                button { padding: 0.6rem 1rem; font-size: 1rem; border: 1px solid #d4d4d8; border-radius: 6px; background: #fafafa; cursor: pointer; text-align: left; }
                button:hover { background: #eee; }
            </style>
        </head>
        <body>
            <form method="get" action="/authorize/select">
                <h1>Choose an identity to sign in as</h1>
        """;

    private const string LoginPageTail = """
            </form>
        </body>
        </html>
        """;

    private static string RenderLoginPage(IEnumerable<OidcUser> users, Dictionary<string, string?> forwardedParams)
    {
        var hiddenInputs = string.Concat(forwardedParams
            .Where(kv => !string.IsNullOrEmpty(kv.Value))
            .Select(kv => $"""<input type="hidden" name="{WebUtility.HtmlEncode(kv.Key)}" value="{WebUtility.HtmlEncode(kv.Value)}">"""));

        var buttons = string.Concat(users.Select(u =>
            $"""<button type="submit" name="user" value="{WebUtility.HtmlEncode(u.Key)}">{WebUtility.HtmlEncode(u.Name)}</button>"""));

        return LoginPageHead + hiddenInputs + buttons + LoginPageTail;
    }

    private static string BuildRedirect(string redirectUri, Dictionary<string, string?> parameters)
    {
        var present = parameters
            .Where(kv => !string.IsNullOrEmpty(kv.Value))
            .ToDictionary(kv => kv.Key, kv => kv.Value);

        return QueryHelpers.AddQueryString(redirectUri, present!);
    }
}
