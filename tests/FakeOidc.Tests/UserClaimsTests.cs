using System.Net;
using System.Text.Json;
using FakeOidc.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Tests;

// A user's "claims" in OIDC_USERS go into both tokens as they are written, so an app
// can be tested against its real provider's claim names and shapes (an organisation id,
// roles as an object keyed by role, ...) without fake-oidc knowing that provider.
public class UserClaimsTests : IClassFixture<FakeOidcFactory>
{
    private const string UserKey = "member";

    private readonly FakeOidcFactory _factory;

    public UserClaimsTests(FakeOidcFactory factory) => _factory = factory;

    private static Dictionary<string, string?> UsersWithClaims(string claimsJson) => new()
    {
        ["OIDC_USERS"] = $$"""
            [{"key":"{{UserKey}}","sub":"member-user","email":"member@test.local","name":"Member User","claims":{{claimsJson}}}]
            """
    };

    private static async Task<Dictionary<string, JsonElement>> TokenPayloadsAsync(HttpClient client, string tokenName)
    {
        var location = await AuthorizeHelper.SelectUserAsync(client, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }, UserKey);

        var tokenResponse = await client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = AuthorizeHelper.GetQueryParam(location, "code")!,
            ["client_id"] = FakeOidcFactory.ClientId,
            ["redirect_uri"] = FakeOidcFactory.RedirectUri
        }));
        Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);

        using var body = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var token = body.RootElement.GetProperty(tokenName).GetString()!;
        return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Base64UrlEncoder.Decode(token.Split('.')[1]))!;
    }

    [Theory]
    [InlineData("access_token")]
    [InlineData("id_token")]
    public async Task Tokens_CarryTheUsersClaims_WithTheirJsonShape(string tokenName)
    {
        var factory = _factory.WithSettings(UsersWithClaims("""
            {
              "org_id": "org-1",
              "project:roles": {"student": {"org-1": "example.test"}},
              "groups": ["a", "b"],
              "level": 3,
              "beta": true
            }
            """));
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var payload = await TokenPayloadsAsync(client, tokenName);

        Assert.Equal("member-user", payload["sub"].GetString());
        Assert.Equal("org-1", payload["org_id"].GetString());
        Assert.Equal(JsonValueKind.Object, payload["project:roles"].ValueKind);
        Assert.Equal("example.test", payload["project:roles"].GetProperty("student").GetProperty("org-1").GetString());
        Assert.Equal(["a", "b"], payload["groups"].EnumerateArray().Select(g => g.GetString()));
        Assert.Equal(3, payload["level"].GetInt32());
        Assert.True(payload["beta"].GetBoolean());
    }

    [Fact]
    public async Task UserWithoutClaims_StillGetsRolesAsAnArray()
    {
        var factory = _factory.WithSettings(UsersWithClaims("{}"));
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var payload = await TokenPayloadsAsync(client, "access_token");

        Assert.Equal(JsonValueKind.Array, payload["roles"].ValueKind);
        Assert.Empty(payload["roles"].EnumerateArray());
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("iss")]
    [InlineData("aud")]
    [InlineData("exp")]
    [InlineData("iat")]
    [InlineData("nbf")]
    [InlineData("nonce")]
    [InlineData("roles")]
    public void AClaimThatFakeOidcSetsItself_StopsTheStart(string reserved)
    {
        var factory = _factory.WithSettings(UsersWithClaims($$"""{"{{reserved}}": "x"}"""));

        var error = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains($"'{reserved}'", error.ToString());
        Assert.Contains($"'{UserKey}'", error.ToString());
    }
}
