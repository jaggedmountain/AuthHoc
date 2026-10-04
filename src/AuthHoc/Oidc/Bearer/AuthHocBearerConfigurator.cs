using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Discovery;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Tokens;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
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
        o.Events = new JwtBearerEvents
        {
            OnMessageReceived = ReadUserInfoBodyToken,
            OnTokenValidated = RejectRevokedChain,
        };
    }

    /// <summary>
    /// RFC 6750 §2.2 form-encoded body token, accepted at userinfo only — the one endpoint OIDC Core §5.3.1 says should
    /// take it. Elsewhere the APIs read JSON bodies, and the header stays the only way in. Sending the token more than
    /// one way is refused (§2: clients MUST NOT use more than one method).
    /// </summary>
    private async Task ReadUserInfoBodyToken(MessageReceivedContext ctx)
    {
        var request = ctx.Request;
        if (!HttpMethods.IsPost(request.Method) ||
            request.Path != DiscoveryDocumentBuilder.EndpointBasePath(options) + "/userinfo" ||
            request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true)
            return;

        var form = await request.ReadFormAsync(ctx.HttpContext.RequestAborted);
        if (!form.TryGetValue("access_token", out var token) || StringValues.IsNullOrEmpty(token))
            return;

        if (token.Count > 1 || request.Headers.Authorization.Count > 0)
        {
            ctx.Fail("The access token must be sent exactly once, by one method");
            return;
        }

        ctx.Token = token.ToString();
    }

    /// <summary>
    /// Refuses a token whose grant chain has been revoked — the authorization code was replayed or a rotated refresh
    /// token reused. RFC 6749 §4.1.2 asks that tokens issued from a replayed code be revoked; a self-contained JWT
    /// can only be revoked by checking. One primary-key lookup, and only for tokens that name a chain (user tokens).
    /// </summary>
    private static async Task RejectRevokedChain(TokenValidatedContext ctx)
    {
        var chain = ctx.Principal?.FindFirst(Constants.ClaimTypes.GrantChain)?.Value;
        if (string.IsNullOrEmpty(chain))
            return;

        var db = ctx.HttpContext.RequestServices.GetRequiredService<AuthHocDbContext>();
        if (await db.Grants.AsNoTracking().AnyAsync(g => g.Id == chain && g.RevokedAt != null, ctx.HttpContext.RequestAborted))
            ctx.Fail("The grant this token was issued from has been revoked");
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
