using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using AuthHoc.Oidc.Token;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthHoc.Oidc.Device;

/// <summary>
/// <c>POST {Oidc:Path}/device_authorization</c> (RFC 8628 §3.1). Authenticates the client the same way the token
/// endpoint does, then mints a device code for the device to poll with and a user code for the person to type.
/// Only the hashes are stored; the plaintext is returned once, here.
/// </summary>
public sealed class DeviceAuthorizationEndpoint(
    ClientAuthenticator authenticator,
    GrantStore grants,
    OidcOptions options,
    TimeProvider time)
{
    public const string Path = "/device_authorization";

    public async Task<IResult> HandleAsync(TokenRequest request, HttpContext ctx, CancellationToken ct)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.Pragma = "no-cache";

        try
        {
            var client = await authenticator.AuthenticateAsync(request, ct);

            if (!client.AllowedGrants.HasToken(Constants.GrantTypes.DeviceCode))
                throw TokenError.UnauthorizedClient("Client is not allowed to use the device grant");

            var requested = string.IsNullOrWhiteSpace(request.Scope) ? client.AllowedScopes : request.Scope;
            if (!requested.IsSubsetOf(client.AllowedScopes))
                throw TokenError.InvalidScope("Requested scope exceeds what the client is allowed");

            var now = time.GetUtcNow();
            var lifetime = TimeSpan.FromMinutes(options.DeviceCodeLifetimeMinutes);
            var deviceCode = StringHashing.RandomHandle();
            var userCode = UserCode.Generate();

            grants.Add(new Grant
            {
                Kind = GrantKind.Device,
                ClientId = client.Id,
                HandleHash = deviceCode.Sha256Hex(),
                UserCodeHash = UserCode.Normalize(userCode)!.Sha256Hex(),
                Scope = ScopeTokens.Join(requested.Tokens()),
                CreatedAt = now,
                ExpiresAt = now + lifetime,
            });
            await grants.SaveAsync(ct);

            var verificationUri = RequestIssuer.From(ctx.Request, options) + VerificationPath();

            return Results.Json(new DeviceAuthorizationResponse(
                DeviceCode: deviceCode,
                UserCode: userCode,
                VerificationUri: verificationUri,
                VerificationUriComplete: QueryHelpers.AddQueryString(verificationUri, "user_code", userCode),
                ExpiresIn: (int)lifetime.TotalSeconds,
                Interval: options.DevicePollIntervalSeconds));
        }
        catch (TokenError error)
        {
            return error.ToResult();
        }
    }

    private string VerificationPath()
    {
        var trimmed = (options.DeviceVerificationPath ?? string.Empty).Trim().Trim('/');
        return trimmed.Length == 0 ? "/Device" : "/" + trimmed;
    }
}
