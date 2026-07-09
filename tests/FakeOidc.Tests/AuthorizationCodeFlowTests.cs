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

        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["state"] = "xyz",
            ["nonce"] = "n123",
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });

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
        Assert.Equal("admin@test.local", accessPrincipal.FindFirst(JwtRegisteredClaimNames.Email)?.Value);
        Assert.Contains("admin", accessPrincipal.FindAll("roles").Select(c => c.Value));

        var idPrincipal = handler.ValidateToken(idToken, validationParameters, out _);
        Assert.Equal("n123", idPrincipal.FindFirst(JwtRegisteredClaimNames.Nonce)?.Value);
    }

    [Fact]
    public async Task RolesClaim_IsEmittedAsJsonArray_NotAsBareString()
    {
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.RegularUserKey
        });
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
        var payloadJson = Base64UrlEncoder.Decode(payloadSegment);
        using var payload = JsonDocument.Parse(payloadJson);
        var roles = payload.RootElement.GetProperty("roles");

        Assert.Equal(JsonValueKind.Array, roles.ValueKind);
        Assert.Equal("user", roles[0].GetString());
    }

    [Fact]
    public async Task FullFlow_WithPlainPkce_Succeeds()
    {
        const string verifier = "plain-verifier-value";

        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_challenge"] = verifier,
            ["code_challenge_method"] = "plain",
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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

        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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
    public async Task Authorize_WithLoginHint_SelectsMatchingUser()
    {
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.RegularUserKey
        });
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
    public async Task Authorize_WithoutLoginHint_FallsBackToDefaultUser()
    {
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        });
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
        // FakeOidcFactory.DefaultSettings configures "admin" as OIDC_DEFAULT_USER.
        Assert.Equal(FakeOidcFactory.AdminSub, jwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Sub).Value);
    }

    [Fact]
    public async Task Authorize_WithUnknownLoginHint_RedirectsWithAccessDenied()
    {
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["state"] = "abc",
            ["login_hint"] = "does-not-exist"
        });

        Assert.Equal("access_denied", AuthorizeHelper.GetQueryParam(location, "error"));
        Assert.Equal("abc", AuthorizeHelper.GetQueryParam(location, "state"));
        Assert.Null(AuthorizeHelper.GetQueryParam(location, "code"));
    }

    [Fact]
    public async Task Token_WithMismatchedClientId_ReturnsBadRequest()
    {
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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
        var location = await AuthorizeHelper.AuthorizeAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri,
            ["login_hint"] = FakeOidcFactory.AdminUserKey
        });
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
