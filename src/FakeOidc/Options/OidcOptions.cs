using FakeOidc.Models;

namespace FakeOidc.Options;

public class OidcOptions
{
    public string Issuer { get; set; } = "http://localhost:5000";

    public string? PrivateKeyPem { get; set; }

    public bool GenerateKey { get; set; } = true;

    public List<OidcClient> Clients { get; set; } = [];

    public List<OidcUser> Users { get; set; } = [];

    public string? DefaultUser { get; set; }

    public int TokenLifetimeSeconds { get; set; } = 3600;

    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;
}
