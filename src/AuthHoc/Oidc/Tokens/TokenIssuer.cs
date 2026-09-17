using AuthHoc.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthHoc.Oidc.Tokens;

/// <summary>Signs access and ID tokens with the ring's current key via <see cref="JsonWebTokenHandler"/>.</summary>
public sealed class TokenIssuer(ISigningKeyRing ring, TimeProvider time) : ITokenIssuer
{
    private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };

    public async Task<string> IssueAccessTokenAsync(TokenDescriptor descriptor, CancellationToken ct)
    {
        var credentials = await ring.GetCurrentAsync(ct);
        return _handler.CreateToken(AccessTokenBuilder.Build(descriptor, time.GetUtcNow(), credentials));
    }

    public async Task<string> IssueIdTokenAsync(TokenDescriptor descriptor, string? accessToken, CancellationToken ct)
    {
        var credentials = await ring.GetCurrentAsync(ct);
        return _handler.CreateToken(IdTokenBuilder.Build(descriptor, accessToken, time.GetUtcNow(), credentials));
    }
}
