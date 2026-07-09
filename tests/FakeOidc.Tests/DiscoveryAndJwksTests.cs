using System.Net;
using System.Text.Json;
using FakeOidc.Tests.Infrastructure;

namespace FakeOidc.Tests;

public class DiscoveryAndJwksTests : IClassFixture<FakeOidcFactory>
{
    private readonly HttpClient _client;

    public DiscoveryAndJwksTests(FakeOidcFactory factory)
    {
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task Discovery_ReturnsExpectedMetadata()
    {
        var response = await _client.GetAsync("/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = body.RootElement;

        Assert.Equal(FakeOidcFactory.Issuer, root.GetProperty("issuer").GetString());
        Assert.Equal($"{FakeOidcFactory.Issuer}/authorize", root.GetProperty("authorization_endpoint").GetString());
        Assert.Equal($"{FakeOidcFactory.Issuer}/token", root.GetProperty("token_endpoint").GetString());
        Assert.Equal($"{FakeOidcFactory.Issuer}/.well-known/jwks.json", root.GetProperty("jwks_uri").GetString());

        var responseTypes = root.GetProperty("response_types_supported").EnumerateArray().Select(e => e.GetString());
        Assert.Contains("code", responseTypes);

        var challengeMethods = root.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString());
        Assert.Contains("S256", challengeMethods);
        Assert.Contains("plain", challengeMethods);

        var grantTypes = root.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString());
        Assert.Contains("authorization_code", grantTypes);
    }

    [Fact]
    public async Task Jwks_ReturnsRsaPublicKey_WithoutPrivateKeyMaterial()
    {
        var response = await _client.GetAsync("/.well-known/jwks.json");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var key = body.RootElement.GetProperty("keys")[0];

        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.Equal("sig", key.GetProperty("use").GetString());
        Assert.Equal("RS256", key.GetProperty("alg").GetString());
        Assert.True(key.TryGetProperty("kid", out _));
        Assert.True(key.TryGetProperty("n", out _));
        Assert.True(key.TryGetProperty("e", out _));

        // Private RSA components must never be exposed on a public JWKS endpoint.
        foreach (var privateField in new[] { "d", "p", "q", "dp", "dq", "qi" })
        {
            Assert.False(key.TryGetProperty(privateField, out _), $"'{privateField}' is private key material and must not be exposed");
        }
    }

    [Fact]
    public async Task Health_ReturnsOk()
    {
        var response = await _client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
