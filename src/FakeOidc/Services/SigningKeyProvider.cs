using System.Security.Cryptography;
using FakeOidc.Options;
using Microsoft.Extensions.Options;

namespace FakeOidc.Services;

// Holds the RSA key pair used to sign issued JWTs and expose the JWKS endpoint.
public class SigningKeyProvider : IDisposable
{
    public RSA Rsa { get; }

    public string KeyId { get; }

    public SigningKeyProvider(IOptions<OidcOptions> options)
    {
        var opts = options.Value;
        Rsa = RSA.Create(2048);

        if (!string.IsNullOrWhiteSpace(opts.PrivateKeyPem))
        {
            // Env vars often carry PEM newlines escaped as literal "\n".
            var pem = opts.PrivateKeyPem.Replace("\\n", "\n");
            Rsa.ImportFromPem(pem);
        }
        else if (!opts.GenerateKey)
        {
            throw new InvalidOperationException(
                "No signing key configured. Set OIDC_PRIVATE_KEY or OIDC_GENERATE_KEY=true.");
        }

        KeyId = Convert.ToHexString(SHA256.HashData(Rsa.ExportRSAPublicKey()))[..16].ToLowerInvariant();
    }

    public void Dispose() => Rsa.Dispose();
}
