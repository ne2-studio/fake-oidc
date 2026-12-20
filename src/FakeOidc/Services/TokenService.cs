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
            Subject = new ClaimsIdentity(BuildUserClaims(user)),
            Claims = ExtraClaims(user)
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
            Subject = new ClaimsIdentity(idClaims),
            Claims = ExtraClaims(user)
        });

        return (accessToken, idToken, _options.TokenLifetimeSeconds);
    }

    // Both tokens carry "sub" and "roles" — roles on the access token so resource
    // servers can authorize requests without a round trip to /oidc/v1/userinfo, and on
    // the id token because OIDC clients commonly read authorization claims off the
    // decoded id_token (e.g. oidc-client-ts's User.profile) rather than the access
    // token, which isn't guaranteed to even be a JWT in a real provider. Always
    // serialized as a JSON array, even for a single role. Other profile claims (name,
    // email, ...) are still looked up on demand from /oidc/v1/userinfo instead of being
    // embedded in either token.
    private static List<Claim> BuildUserClaims(OidcUser user) =>
    [
        new Claim(JwtRegisteredClaimNames.Sub, user.Sub),
        new Claim("roles", JsonSerializer.Serialize(user.Roles), System.IdentityModel.Tokens.Jwt.JsonClaimValueTypes.JsonArray)
    ];

    // The user's own "claims" from OIDC_USERS, in both tokens for the same reason as
    // "roles", keeping each value's JSON shape (string, number, array, object).
    // Startup rejects any that would replace a claim set above (see ReservedClaims).
    private static Dictionary<string, object> ExtraClaims(OidcUser user) =>
        user.Claims.ToDictionary(c => c.Key, c => (object)c.Value);

    // Claims fake-oidc sets itself: a user's "claims" cannot override them.
    public static readonly IReadOnlySet<string> ReservedClaims = new HashSet<string>
    {
        JwtRegisteredClaimNames.Sub, JwtRegisteredClaimNames.Iss, JwtRegisteredClaimNames.Aud,
        JwtRegisteredClaimNames.Exp, JwtRegisteredClaimNames.Iat, JwtRegisteredClaimNames.Nbf,
        JwtRegisteredClaimNames.Nonce, "roles"
    };
}
