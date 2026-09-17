namespace AuthHoc.Oidc.Tokens;

/// <summary>A freshly minted refresh token: <see cref="Token"/> goes to the client, only <see cref="Hash"/> is persisted (<c>Grant.HandleHash</c>).</summary>
public sealed record RefreshTokenHandle(string Token, string Hash);
