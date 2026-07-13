using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FakeOidc.Options;
using FakeOidc.Services;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FakeOidc.Endpoints;

public static class UserInfoEndpoints
{
    public static void MapUserInfoEndpoints(this WebApplication app)
    {
        app.MapGet("/oidc/v1/userinfo", (
            HttpRequest request,
            IOptions<OidcOptions> options,
            SigningKeyProvider keyProvider) =>
        {
            var authorization = request.Headers.Authorization.ToString();
            if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                return Results.Unauthorized();
            }

            var accessToken = authorization["Bearer ".Length..].Trim();
            var opts = options.Value;

            var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
            var validationParameters = new TokenValidationParameters
            {
                ValidIssuer = opts.Issuer,
                ValidateAudience = false,
                IssuerSigningKey = new RsaSecurityKey(keyProvider.Rsa) { KeyId = keyProvider.KeyId },
                ValidateLifetime = true
            };

            ClaimsPrincipal principal;
            try
            {
                principal = handler.ValidateToken(accessToken, validationParameters, out _);
            }
            catch (Exception)
            {
                return Results.Unauthorized();
            }

            var sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
            var user = opts.Users.FirstOrDefault(u => u.Sub == sub);
            if (user is null)
            {
                return Results.Unauthorized();
            }

            var nameParts = user.Name.Split(' ', 2);
            var givenName = nameParts.ElementAtOrDefault(0) ?? string.Empty;
            var familyName = nameParts.ElementAtOrDefault(1) ?? string.Empty;

            return Results.Ok(new
            {
                sub = user.Sub,
                name = user.Name,
                given_name = givenName,
                family_name = familyName,
                email = user.Email,
                email_verified = true
            });
        });
    }
}
