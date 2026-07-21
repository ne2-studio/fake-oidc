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
            Subject = new ClaimsIdentity(BuildAccessTokenClaims(user))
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

    // Tokens only carry "sub" — profile claims (name, email, ...) are looked up
    // on demand from /oidc/v1/userinfo instead of being embedded in the JWT.
    private static List<Claim> BuildUserClaims(OidcUser user) =>
        [new Claim(JwtRegisteredClaimNames.Sub, user.Sub)];

    // The access token additionally carries "roles" so resource servers can
    // authorize requests without a round trip to /oidc/v1/userinfo. Always
    // serialized as a JSON array, even for a single role.
    private static List<Claim> BuildAccessTokenClaims(OidcUser user)
    {
        var claims = BuildUserClaims(user);
        claims.Add(new Claim("roles", JsonSerializer.Serialize(user.Roles), System.IdentityModel.Tokens.Jwt.JsonClaimValueTypes.JsonArray));
        return claims;
    }
}
