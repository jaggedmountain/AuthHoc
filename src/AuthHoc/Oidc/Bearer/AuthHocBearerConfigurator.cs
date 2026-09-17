using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Tokens;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Bearer;

/// <summary>
/// Configures the <see cref="AuthHocSchemes.Bearer"/> JwtBearer scheme to validate our own access tokens in-process:
/// keys come from <see cref="ISigningKeyRing"/>, the expected issuer is derived from the current request
/// (<see cref="RequestIssuer"/>), and lifetime is checked against <see cref="TimeProvider"/>. No metadata round-trip to self.
/// Audience is not validated here — each API endpoint decides its own audience/scope requirements.
/// </summary>
public sealed class AuthHocBearerConfigurator(
    ISigningKeyRing ring,
    IHttpContextAccessor httpContextAccessor,
    OidcOptions options,
    TimeProvider time) : IConfigureNamedOptions<JwtBearerOptions>
{
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    public void Configure(string? name, JwtBearerOptions o)
    {
        if (name != AuthHocSchemes.Bearer)
            return;

        o.MapInboundClaims = false;
        o.RequireHttpsMetadata = false;
        o.SaveToken = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            IssuerValidator = ValidateIssuer,
            ValidateIssuerSigningKey = false,
            IssuerSigningKeyResolver = ResolveKeys,
            ValidateAudience = false,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            LifetimeValidator = ValidateLifetime,
            ValidTypes = [AccessTokenBuilder.TokenType],
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            NameClaimType = Constants.ClaimTypes.Subject,
            RoleClaimType = Constants.ClaimTypes.Role,
            ClockSkew = ClockSkew,
        };
    }

    public void Configure(JwtBearerOptions options) => Configure(Options.DefaultName, options);

    private string ValidateIssuer(string issuer, SecurityToken token, TokenValidationParameters parameters)
    {
        var expected = ExpectedIssuer();
        if (expected is not null && string.Equals(issuer, expected, StringComparison.Ordinal))
            return issuer;

        throw new SecurityTokenInvalidIssuerException($"Issuer '{issuer}' does not match '{expected}'.") { InvalidIssuer = issuer };
    }

    private string? ExpectedIssuer()
    {
        var request = httpContextAccessor.HttpContext?.Request;
        if (request is not null)
            return RequestIssuer.From(request, options);

        return string.IsNullOrWhiteSpace(options.Issuer) ? null : options.Issuer.TrimEnd('/');
    }

    private IEnumerable<SecurityKey> ResolveKeys(string token, SecurityToken securityToken, string kid, TokenValidationParameters parameters)
    {
        // The ring answers from an in-memory snapshot; this only touches the database when the snapshot is stale.
        var keys = ring.GetPublicKeysAsync(CancellationToken.None).ConfigureAwait(false).GetAwaiter().GetResult();
        return string.IsNullOrEmpty(kid) ? keys : keys.Where(k => k.Kid == kid);
    }

    private bool ValidateLifetime(DateTime? notBefore, DateTime? expires, SecurityToken token, TokenValidationParameters parameters)
    {
        if (expires is null)
            return false;

        var now = time.GetUtcNow().UtcDateTime;
        if (notBefore is { } nbf && nbf > now + ClockSkew)
            return false;

        return expires.Value + ClockSkew > now;
    }
}
