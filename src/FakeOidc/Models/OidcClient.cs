namespace FakeOidc.Models;

public class OidcClient
{
    public string ClientId { get; set; } = string.Empty;

    public List<string> RedirectUris { get; set; } = [];

    public List<string> PostLogoutRedirectUris { get; set; } = [];
}
