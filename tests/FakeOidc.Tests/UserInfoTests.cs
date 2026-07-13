using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using FakeOidc.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace FakeOidc.Tests;

public class UserInfoTests : IClassFixture<FakeOidcFactory>
{
    private readonly HttpClient _client;

    public UserInfoTests(FakeOidcFactory factory)
    {
        _client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    private async Task<string> IssueAccessTokenAsync(string userKey)
    {
        var location = await AuthorizeHelper.SelectUserAsync(_client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, userKey);
        var code = AuthorizeHelper.GetQueryParam(location, "code");

        var tokenResponse = await _client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        return body.RootElement.GetProperty("access_token").GetString()!;
    }

    [Fact]
    public async Task UserInfo_WithValidAccessToken_ReturnsProfileClaims()
    {
        var accessToken = await IssueAccessTokenAsync(FakeOidcFactory.AdminUserKey);

        var request = new HttpRequestMessage(HttpMethod.Get, "/oidc/v1/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = body.RootElement;

        Assert.Equal(FakeOidcFactory.AdminSub, root.GetProperty("sub").GetString());
        Assert.Equal("Admin User", root.GetProperty("name").GetString());
        Assert.Equal("Admin", root.GetProperty("given_name").GetString());
        Assert.Equal("User", root.GetProperty("family_name").GetString());
        Assert.Equal("admin@test.local", root.GetProperty("email").GetString());
        Assert.True(root.GetProperty("email_verified").GetBoolean());
    }

    [Fact]
    public async Task UserInfo_WithoutAuthorizationHeader_ReturnsUnauthorized()
    {
        var response = await _client.GetAsync("/oidc/v1/userinfo");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task UserInfo_WithGarbageToken_ReturnsUnauthorized()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/oidc/v1/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "not-a-real-jwt");
        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
