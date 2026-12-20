using System.Text.Json;

namespace FakeOidc.Models;

public class OidcUser
{
    public string Key { get; set; } = string.Empty;

    public string Sub { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public List<string> Roles { get; set; } = [];

    // Extra claims for both tokens, written as they go into the JWT: any JSON value, so an
    // app can be tested with its real provider's claim names and shapes.
    public Dictionary<string, JsonElement> Claims { get; set; } = [];
}
