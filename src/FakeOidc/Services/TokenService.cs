using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using FakeOidc.Models;
using FakeOidc.Options;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Services;

// Issues signed access and id tokens for a redeemed authorization code.
public class TokenService(SigningKeyProvider signingKeyProvider, IOptions<OidcOptions> options)
{
    private readonly OidcOptions _options = options.Value;
    private readonly JwtSecurityTokenHandler _handler = new();

    public (string AccessToken, string IdToken, int ExpiresIn) IssueTokens(OidcUser user, string clientId, string? nonce)
    {
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddSeconds(_options.TokenLifetimeSeconds);

        var credentials = new SigningCredentials(
            new RsaSecurityKey(signingKeyProvider.Rsa) { KeyId = signingKeyProvider.KeyId },
            SecurityAlgorithms.RsaSha256);

        var accessToken = _handler.CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = clientId,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            SigningCredentials = credentials,
            Subject = new ClaimsIdentity(BuildUserClaims(user))
        });

        var idClaims = BuildUserClaims(user);
        if (!string.IsNullOrEmpty(nonce))
        {
            idClaims.Add(new Claim(JwtRegisteredClaimNames.Nonce, nonce));
        }

        var idToken = _handler.CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = clientId,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            SigningCredentials = credentials,
            Subject = new ClaimsIdentity(idClaims)
        });

        return (accessToken, idToken, _options.TokenLifetimeSeconds);
    }

    private static List<Claim> BuildUserClaims(OidcUser user)
    {
        var rolesJson = JsonSerializer.Serialize(user.Roles);
        return
        [
            new Claim(JwtRegisteredClaimNames.Sub, user.Sub),
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            new Claim("name", user.Name),
            new Claim("roles", rolesJson, JsonClaimValueTypes.JsonArray)
        ];
    }
}
