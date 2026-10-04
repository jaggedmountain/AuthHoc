using System.Security.Claims;

namespace AuthHoc.Abstractions;

/// <summary>Signs JWTs with the current key. Implemented by Oidc/Tokens; consumed by Oidc grant handlers.</summary>
public interface ITokenIssuer
{
    Task<string> IssueAccessTokenAsync(TokenDescriptor descriptor, CancellationToken ct);

    /// <param name="accessToken">When present, <c>at_hash</c> is included.</param>
    Task<string> IssueIdTokenAsync(TokenDescriptor descriptor, string? accessToken, CancellationToken ct);
}

public sealed record TokenDescriptor(
    string Issuer,
    string Subject,
    string ClientId,
    IReadOnlyList<string> Audiences,
    string Scope,
    IReadOnlyList<Claim> Claims,
    TimeSpan Lifetime,
    string? Nonce,
    DateTimeOffset? AuthTime,
    string? SessionId,
    IReadOnlyList<string>? Amr = null,
    string? GrantChain = null);
