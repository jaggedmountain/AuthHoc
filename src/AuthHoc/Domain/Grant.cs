namespace AuthHoc.Domain;

/// <summary>Authorization code, refresh token, or remembered consent. Handles are never stored — only their sha256.</summary>
public class Grant
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");
    public GrantKind Kind { get; set; }
    public required string ClientId { get; set; }
    public string? UserId { get; set; }
    public string? HandleHash { get; set; }
    public string Scope { get; set; } = string.Empty;
    public string? Nonce { get; set; }
    public string? RedirectUri { get; set; }
    public string? CodeChallenge { get; set; }
    public string? CodeChallengeMethod { get; set; }
    public string? SessionId { get; set; }
    public DateTimeOffset? AuthTime { get; set; }

    /// <summary>
    /// Space-delimited RFC 8176 methods the user signed in with (<c>pwd</c>, <c>otp</c>, …), captured from the session
    /// when the grant is created. The session cookie is gone by the time the token endpoint runs; this is how the ID
    /// token still reports <c>amr</c> and the <c>acr</c> derived from it. Copied along refresh chains.
    /// </summary>
    public string? Amr { get; set; }

    /// <summary>
    /// The authorization request's <c>claims</c> parameter (OIDC Core §5.5), normalized to the claim names asked for
    /// per destination — see <see cref="Oidc.Authorize.ClaimsRequest"/>. Read again at the token endpoint (ID token)
    /// and at userinfo, which finds it through the access token's grant chain. Copied along refresh chains.
    /// </summary>
    public string? ClaimsRequest { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>
    /// Refresh grants only: Id of the authorization-code grant that started the rotation chain.
    /// Code replay or refresh-token reuse revokes every grant sharing this value.
    /// </summary>
    public string? ChainId { get; set; }

    /// <summary>Refresh grants only: when the chain began. Rotation caps <see cref="ExpiresAt"/> at this plus <c>RefreshAbsolute</c>.</summary>
    public DateTimeOffset? ChainStartedAt { get; set; }

    /// <summary>
    /// Device grants only: sha256 of the normalized user code the person types at the verification page.
    /// <see cref="UserId"/> null means nobody has approved it yet; <see cref="RevokedAt"/> means the user denied it.
    /// </summary>
    public string? UserCodeHash { get; set; }

    /// <summary>Device grants only: when the device last polled the token endpoint, for RFC 8628 <c>slow_down</c>.</summary>
    public DateTimeOffset? LastPolledAt { get; set; }
}
