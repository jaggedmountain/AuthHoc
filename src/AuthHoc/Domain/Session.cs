namespace AuthHoc.Domain;

/// <summary>
/// A sign-in, recorded so administrators can see who is signed in. The session itself is still the cookie; this
/// row mirrors it. Created on every cookie sign-in, whichever way the user signed in; ended on sign-out.
/// </summary>
public class Session
{
    /// <summary>The cookie's <c>sid</c> claim, which tokens issued during the session also carry.</summary>
    public required string Id { get; set; }

    public required string UserId { get; set; }

    /// <summary>Space-delimited RFC 8176 methods, as in the cookie's <c>amr</c>.</summary>
    public string Amr { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Last request carrying the cookie, to within <c>SessionRecorder.TouchInterval</c>.</summary>
    public DateTimeOffset LastSeenAt { get; set; }

    /// <summary>Signed out, or ended because the account became unusable. An ended session's cookie is refused.</summary>
    public DateTimeOffset? EndedAt { get; set; }

    /// <summary>
    /// The issuer the session was signed in under — the host its cookie belongs to, which is the issuer every client in
    /// it saw. Logout notifications are signed as this issuer. Null for sessions recorded before it was.
    /// </summary>
    public string? Issuer { get; set; }

    public string? UserAgent { get; set; }
    public string? RemoteIp { get; set; }
}
