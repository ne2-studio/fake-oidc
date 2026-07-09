using System.Security.Cryptography;
using System.Text;

namespace FakeOidc.Tests.Infrastructure;

public static class Pkce
{
    public static (string Verifier, string Challenge) CreateS256Pair()
    {
        var verifier = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return (verifier, challenge);
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
