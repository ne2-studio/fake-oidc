using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Text.Json;
using FakeOidc.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Tests;

public class AuthorizationCodeFlowTests : IClassFixture<FakeOidcFactory>, IDisposable
{
    private readonly FakeOidcFactory _factory;
    private readonly HttpClient _client;

    public AuthorizationCodeFlowTests(FakeOidcFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public void Dispose() => _client.Dispose();

    [Fact]
    public async Task FullFlow_WithS256Pkce_IssuesJwtValidAgainstOwnJwks()
    {
        var (verifier, challenge) = Pkce.CreateS256Pair();

        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["state"] = "xyz",
            ["nonce"] = "n123",
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256"
        }, FakeOidcFactory.AdminUserKey);

        Assert.StartsWith(FakeOidcFactory.RedirectUri, location.ToString(), StringComparison.Ordinal);
        var code = AuthorizeHelper.GetQueryParam(location, "code");
        Assert.False(string.IsNullOrEmpty(code));
        Assert.Equal("xyz", AuthorizeHelper.GetQueryParam(location, "state"));

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_verifier"] = verifier
        }));

        Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);
        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var root = body.RootElement;

        Assert.Equal("Bearer", root.GetProperty("token_type").GetString());
        Assert.Equal(3600, root.GetProperty("expires_in").GetInt32());
        var accessToken = root.GetProperty("access_token").GetString()!;
        var idToken = root.GetProperty("id_token").GetString()!;

        var signingKey = await JwksClient.GetSigningKeyAsync(_client);
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var validationParameters = new TokenValidationParameters
        {
            ValidIssuer = FakeOidcFactory.Issuer,
            ValidAudience = FakeOidcFactory.ClientId,
            IssuerSigningKey = signingKey,
            ValidateLifetime = true
        };

        var accessPrincipal = handler.ValidateToken(accessToken, validationParameters, out _);
        Assert.Equal(FakeOidcFactory.AdminSub, accessPrincipal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value);

        var idPrincipal = handler.ValidateToken(idToken, validationParameters, out _);
        Assert.Equal("n123", idPrincipal.FindFirst(JwtRegisteredClaimNames.Nonce)?.Value);
    }

    [Fact]
    public async Task Tokens_OnlyCarrySubClaim_NoProfileInfo()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.RegularUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var accessToken = body.RootElement.GetProperty("access_token").GetString()!;
        var idToken = body.RootElement.GetProperty("id_token").GetString()!;

        foreach (var token in new[] { accessToken, idToken })
        {
            var payloadSegment = token.Split('.')[1];
            using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(payloadSegment));

            Assert.Equal(FakeOidcFactory.RegularSub, payload.RootElement.GetProperty("sub").GetString());
            Assert.False(payload.RootElement.TryGetProperty("email", out _));
            Assert.False(payload.RootElement.TryGetProperty("name", out _));
            Assert.False(payload.RootElement.TryGetProperty("given_name", out _));
            Assert.False(payload.RootElement.TryGetProperty("family_name", out _));
        }

        // Unlike name/email/given_name/family_name, "roles" is deliberately embedded in
        // both tokens rather than looked up from /oidc/v1/userinfo — see
        // AccessToken_CarriesRolesClaim / IdToken_CarriesRolesClaim below.
        var idPayloadSegment = idToken.Split('.')[1];
        using var idPayload = JsonDocument.Parse(Base64UrlEncoder.Decode(idPayloadSegment));
        Assert.True(idPayload.RootElement.TryGetProperty("roles", out _));
    }

    [Fact]
    public async Task AccessToken_CarriesRolesClaim()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var accessToken = body.RootElement.GetProperty("access_token").GetString()!;

        var payloadSegment = accessToken.Split('.')[1];
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(payloadSegment));

        var roles = payload.RootElement.GetProperty("roles");
        Assert.Equal(JsonValueKind.Array, roles.ValueKind);
        Assert.Equal(["admin"], roles.EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task IdToken_CarriesRolesClaim()
    {
        // OIDC clients (e.g. oidc-client-ts, whose User.profile is decoded from the
        // id_token) commonly read authorization roles here rather than off the access
        // token, which isn't guaranteed to be a parseable JWT in a real provider.
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var idToken = body.RootElement.GetProperty("id_token").GetString()!;

        var payloadSegment = idToken.Split('.')[1];
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(payloadSegment));

        var roles = payload.RootElement.GetProperty("roles");
        Assert.Equal(JsonValueKind.Array, roles.ValueKind);
        Assert.Equal(["admin"], roles.EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task FullFlow_WithPlainPkce_Succeeds()
    {
        const string verifier = "plain-verifier-value";

        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_challenge"] = verifier,
            ["code_challenge_method"] = "plain"
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_verifier"] = verifier
        }));

        Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);
    }

    [Fact]
    public async Task FullFlow_WithoutPkce_TokenSucceedsWithoutVerifier()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);
    }

    [Fact]
    public async Task WrongPkceVerifier_DoesNotBurnCode_RetryWithCorrectVerifierSucceeds()
    {
        var (verifier, challenge) = Pkce.CreateS256Pair();

        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256"
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var wrongAttempt = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_verifier"] = "not-the-right-verifier"
        }));
        Assert.Equal(HttpStatusCode.BadRequest, wrongAttempt.StatusCode);

        var correctAttempt = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_verifier"] = verifier
        }));
        Assert.Equal(HttpStatusCode.OK, correctAttempt.StatusCode);
    }

    [Fact]
    public async Task ReplayingAConsumedCode_ReturnsBadRequest()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        };

        var first = await _client.PostAsync("/token", new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        var replay = await _client.PostAsync("/token", new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    [Fact]
    public async Task Authorize_WithUnknownClientId_ReturnsBadRequest()
    {
        var response = await _client.GetAsync("/authorize?response_type=code&client_id=unknown-client&redirect_uri=http://localhost:3000/callback");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Authorize_WithUnregisteredRedirectUri_ReturnsBadRequest()
    {
        var response = await _client.GetAsync(
            $"/authorize?response_type=code&client_id={FakeOidcFactory.ClientId}&redirect_uri=http://evil.example/callback");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Authorize_RendersLoginPage_ListingAllConfiguredUsers()
    {
        var html = await AuthorizeHelper.GetLoginPageAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        });

        Assert.Contains($"value=\"{FakeOidcFactory.AdminUserKey}\"", html);
        Assert.Contains($"value=\"{FakeOidcFactory.RegularUserKey}\"", html);
        Assert.Contains("Admin User", html);
        Assert.Contains("Normal User", html);
    }

    [Fact]
    public async Task AuthorizeSelect_ChoosesRequestedUser()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.RegularUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var accessToken = body.RootElement.GetProperty("access_token").GetString()!;
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(accessToken);
        Assert.Equal(FakeOidcFactory.RegularSub, jwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Sub).Value);
    }

    [Fact]
    public async Task AuthorizeSelect_WithUnknownUser_RedirectsWithAccessDenied()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["state"] = "abc"
        }, "does-not-exist");

        Assert.Equal("access_denied", AuthorizeHelper.GetQueryParam(location, "error"));
        Assert.Equal("abc", AuthorizeHelper.GetQueryParam(location, "state"));
        Assert.Null(AuthorizeHelper.GetQueryParam(location, "code"));
    }

    [Fact]
    public async Task Token_WithMismatchedClientId_ReturnsBadRequest()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var response = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = "a-different-client",
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Token_WithMismatchedRedirectUri_ReturnsBadRequest()
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, FakeOidcFactory.AdminUserKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var response = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = "http://localhost:3000/other-callback"
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Token_WithUnknownCode_ReturnsBadRequest()
    {
        var response = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = "this-code-was-never-issued",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Token_WithUnsupportedGrantType_ReturnsBadRequest()
    {
        var response = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = FakeOidcFactory.ClientId
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
