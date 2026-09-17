using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Token;

/// <summary>
/// <c>client_secret_basic</c> / <c>client_secret_post</c> with constant-time comparison of sha256 hashes.
/// A client with no secrets is public and passes without a secret; grant handlers decide what public clients may do.
/// </summary>
public sealed class ClientAuthenticator(AuthHocDbContext db, TimeProvider time)
{
    public async Task<Client> AuthenticateAsync(TokenRequest request, CancellationToken ct)
    {
        var (clientId, secret) = Resolve(request);

        if (string.IsNullOrEmpty(clientId))
            throw TokenError.InvalidClient("Client authentication is required");

        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == clientId, ct);
        if (client is null || !client.Enabled)
            throw TokenError.InvalidClient("Unknown or disabled client");

        if (string.IsNullOrEmpty(secret))
        {
            if (client.IsPublic)
                return client;

            throw TokenError.InvalidClient("Client secret is required");
        }

        var now = time.GetUtcNow();
        var presented = secret.Sha256Hex();
        var matched = false;
        foreach (var stored in client.Secrets)
        {
            var live = stored.Kind == SecretKind.Sha256 && (stored.ExpiresAt is null || stored.ExpiresAt > now);
            matched |= live & StringHashing.FixedTimeEquals(stored.Value, presented);
        }

        if (!matched)
            throw TokenError.InvalidClient("Client authentication failed");

        return client;
    }

    /// <summary>Header wins; a body that disagrees with it, or that also carries a secret, is rejected (RFC 6749 §2.3).</summary>
    private static (string? ClientId, string? Secret) Resolve(TokenRequest request)
    {
        if (request.Basic is null)
            return (request.ClientId, request.ClientSecret);

        if (request.ClientId is not null && !string.Equals(request.ClientId, request.Basic.ClientId, StringComparison.Ordinal))
            throw TokenError.InvalidRequest("client_id in the body does not match the Authorization header");

        if (!string.IsNullOrEmpty(request.ClientSecret))
            throw TokenError.InvalidRequest("Client authentication was supplied more than once");

        return (request.Basic.ClientId, request.Basic.Secret);
    }
}
