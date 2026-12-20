using System.Text.Json;
using FakeOidc.Endpoints;
using FakeOidc.Models;
using FakeOidc.Options;
using FakeOidc.Services;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// Built lazily from IConfiguration once the host is fully assembled, so config
// overrides applied by WebApplicationFactory in integration tests take effect.
builder.Services.AddSingleton(sp => Options.Create(BuildOidcOptions(sp.GetRequiredService<IConfiguration>())));
builder.Services.AddSingleton<SigningKeyProvider>();
builder.Services.AddSingleton<AuthorizationCodeStore>();
builder.Services.AddSingleton<TokenService>();

// This is a local-dev fake OIDC server, not a real IdP, so browsers on any
// origin are allowed to call it directly (discovery doc, token endpoint, etc.).
builder.Services.AddCors(options => options.AddDefaultPolicy(policy =>
    policy.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()));

var app = builder.Build();

app.UseCors();

var oidcOptions = app.Services.GetRequiredService<IOptions<OidcOptions>>().Value;
app.Logger.LogInformation(
    "fake-oidc starting: issuer={Issuer}, clients={ClientCount}, users={UserCount}",
    oidcOptions.Issuer, oidcOptions.Clients.Count, oidcOptions.Users.Count);

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
app.MapDiscoveryEndpoints();
app.MapAuthorizeEndpoints();
app.MapTokenEndpoints();
app.MapUserInfoEndpoints();
app.MapLogoutEndpoints();

app.Run();

static OidcOptions BuildOidcOptions(IConfiguration configuration)
{
    var jsonOptions = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };

    var options = new OidcOptions
    {
        Issuer = configuration["OIDC_ISSUER"] ?? "http://localhost:5000",
        PrivateKeyPem = configuration["OIDC_PRIVATE_KEY"],
        GenerateKey = !bool.TryParse(configuration["OIDC_GENERATE_KEY"], out var generateKey) || generateKey,
        TokenLifetimeSeconds = int.TryParse(configuration["OIDC_TOKEN_LIFETIME_SECONDS"], out var lifetime)
            ? lifetime
            : 3600
    };

    var clientsJson = configuration["OIDC_CLIENTS"];
    if (!string.IsNullOrWhiteSpace(clientsJson))
    {
        options.Clients = JsonSerializer.Deserialize<List<OidcClient>>(clientsJson, jsonOptions) ?? [];
    }

    var usersJson = configuration["OIDC_USERS"];
    if (!string.IsNullOrWhiteSpace(usersJson))
    {
        options.Users = JsonSerializer.Deserialize<List<OidcUser>>(usersJson, jsonOptions) ?? [];
    }

    foreach (var user in options.Users)
    {
        user.Claims ??= [];
        if (user.Claims.Keys.FirstOrDefault(TokenService.ReservedClaims.Contains) is { } reserved)
        {
            throw new InvalidOperationException(
                $"OIDC_USERS: user '{user.Key}' sets the claim '{reserved}' in \"claims\", but fake-oidc sets it itself" +
                (reserved == "roles" ? " (use the user's \"roles\" instead)." : "."));
        }
    }

    return options;
}

// Exposed so WebApplicationFactory<Program> can host this app in integration tests.
public partial class Program;
