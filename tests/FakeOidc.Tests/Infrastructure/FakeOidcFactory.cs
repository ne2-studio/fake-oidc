using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace FakeOidc.Tests.Infrastructure;

// Boots the app in-process with test-controlled OIDC_* configuration, mirroring how
// it's configured in production (env vars) without touching real process state.
public class FakeOidcFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "https://fake-oidc.test";
    public const string ClientId = "frontend";
    public const string RedirectUri = "http://localhost:3000/callback";
    public const string AdminUserKey = "admin";
    public const string AdminSub = "admin-user";
    public const string RegularUserKey = "user";
    public const string RegularSub = "normal-user";

    public static readonly IReadOnlyDictionary<string, string?> DefaultSettings = new Dictionary<string, string?>
    {
        ["OIDC_ISSUER"] = Issuer,
        ["OIDC_GENERATE_KEY"] = "true",
        ["OIDC_DEFAULT_USER"] = AdminUserKey,
        ["OIDC_TOKEN_LIFETIME_SECONDS"] = "3600",
        ["OIDC_CLIENTS"] = $$"""[{"clientId":"{{ClientId}}","redirectUris":["{{RedirectUri}}"]}]""",
        ["OIDC_USERS"] = $$"""
            [
              {"key":"{{AdminUserKey}}","sub":"{{AdminSub}}","email":"admin@test.local","name":"Admin User","roles":["admin"]},
              {"key":"{{RegularUserKey}}","sub":"{{RegularSub}}","email":"user@test.local","name":"Normal User","roles":["user"]}
            ]
            """
    };

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(DefaultSettings));
    }

    // Returns a new factory with extra OIDC_* settings layered on top of the defaults
    // (last-added config source wins), for tests that need a non-default setup.
    public WebApplicationFactory<Program> WithSettings(IReadOnlyDictionary<string, string?> overrides) =>
        WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(overrides)));
}
