using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Tests.Infrastructure;

public static class JwksClient
{
    // Fetches the provider's own published JWKS and rebuilds the public key it describes,
    // so tests can cryptographically verify a token the same way a real relying party would.
    public static async Task<RsaSecurityKey> GetSigningKeyAsync(HttpClient client)
    {
        var json = await client.GetStringAsync("/.well-known/jwks.json");
        using var document = JsonDocument.Parse(json);
        var key = document.RootElement.GetProperty("keys")[0];

        var modulus = Base64UrlEncoder.DecodeBytes(key.GetProperty("n").GetString());
        var exponent = Base64UrlEncoder.DecodeBytes(key.GetProperty("e").GetString());
        var kid = key.GetProperty("kid").GetString();

        var rsa = RSA.Create(new RSAParameters { Modulus = modulus, Exponent = exponent });
        return new RsaSecurityKey(rsa) { KeyId = kid };
    }
}
