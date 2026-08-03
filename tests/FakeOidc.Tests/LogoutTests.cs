using System.Net;
using System.Text.Json;
using FakeOidc.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace FakeOidc.Tests;

public class LogoutTests : IClassFixture<FakeOidcFactory>
{
    private const string PostLogoutRedirectUri = "http://localhost:3000/logged-out";

    private readonly FakeOidcFactory _factory;
    private readonly HttpClient _client;

    public LogoutTests(FakeOidcFactory factory)
    {
        _factory = factory;
        _client = WithPostLogoutRedirectUri().CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    private WebApplicationFactory<Program> WithPostLogoutRedirectUri() =>
        _factory.WithSettings(new Dictionary<string, string?>
        {
            ["OIDC_CLIENTS"] = $$"""
                [{"clientId":"{{FakeOidcFactory.ClientId}}","redirectUris":["{{FakeOidcFactory.RedirectUri}}"],"postLogoutRedirectUris":["{{PostLogoutRedirectUri}}"]}]
                """
        });

    private async Task<string> IssueIdTokenAsync()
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
        return body.RootElement.GetProperty("id_token").GetString()!;
    }

    [Fact]
    public async Task EndSession_WithoutPostLogoutRedirectUri_ReturnsOk()
    {
        var response = await _client.GetAsync("/oidc/v1/end_session");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task EndSession_WithClientIdAndRegisteredRedirectUri_Redirects()
    {
        var response = await _client.GetAsync(
            $"/oidc/v1/end_session?client_id={FakeOidcFactory.ClientId}&post_logout_redirect_uri={Uri.EscapeDataString(PostLogoutRedirectUri)}&state=xyz");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(PostLogoutRedirectUri, $"{location.Scheme}://{location.Authority}{location.AbsolutePath}");
        Assert.Equal("xyz", AuthorizeHelper.GetQueryParam(location, "state"));
    }

    [Fact]
    public async Task EndSession_WithIdTokenHintInsteadOfClientId_Redirects()
    {
        var idToken = await IssueIdTokenAsync();

        var response = await _client.GetAsync(
            $"/oidc/v1/end_session?id_token_hint={idToken}&post_logout_redirect_uri={Uri.EscapeDataString(PostLogoutRedirectUri)}");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
    }

    [Fact]
    public async Task EndSession_WithUnregisteredRedirectUri_ReturnsBadRequest()
    {
        var response = await _client.GetAsync(
            $"/oidc/v1/end_session?client_id={FakeOidcFactory.ClientId}&post_logout_redirect_uri={Uri.EscapeDataString("http://evil.example/steal")}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task EndSession_WithUnknownClientId_ReturnsBadRequest()
    {
        var response = await _client.GetAsync(
            $"/oidc/v1/end_session?client_id=unknown-client&post_logout_redirect_uri={Uri.EscapeDataString(PostLogoutRedirectUri)}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task EndSession_WithNeitherClientIdNorIdTokenHint_ReturnsBadRequest()
    {
        var response = await _client.GetAsync(
            $"/oidc/v1/end_session?post_logout_redirect_uri={Uri.EscapeDataString(PostLogoutRedirectUri)}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
