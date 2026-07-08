namespace FakeOidc.Models;

public class OidcUser
{
    public string Key { get; set; } = string.Empty;

    public string Sub { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public List<string> Roles { get; set; } = [];
}
