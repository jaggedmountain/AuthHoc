namespace AuthHoc.Authentication;

public sealed class AuthenticationOptions
{
    public int CookieLifetimeMinutes { get; set; } = 480;

    /// <summary>
    /// Every session must be two-factor. A password sign-in needs an authenticator code, and a user without one
    /// enrols before getting a session. A passkey that verified the user (PIN or biometric) already is two factors
    /// and satisfies it; one that only tested presence is refused, so this also turns on
    /// <see cref="PasskeyOptions.RequireUserVerification"/>. Certificate sign-in is governed by
    /// <see cref="CertificateOptions"/>. Takes effect at once: existing single-factor sessions are rejected.
    /// </summary>
    public bool RequireTotp { get; set; }
    public PasswordOptions Password { get; set; } = new();
    public CertificateOptions Certificate { get; set; } = new();
    public PasskeyOptions Passkey { get; set; } = new();
    public RegistrationOptions Registration { get; set; } = new();
    public InvitationOptions Invitation { get; set; } = new();
    public LockoutOptions Lockout { get; set; } = new();
    public RateLimitOptions RateLimit { get; set; } = new();
}

/// <summary>
/// Per-account defence against guessing. Failed password and TOTP attempts share one counter, and only a completed
/// sign-in resets it — passing the password step alone does not, or an attacker holding the password could reset the
/// count between rounds of TOTP guesses.
/// </summary>
public sealed class LockoutOptions
{
    /// <summary>Consecutive failures that lock the account. 0 turns lockout off.</summary>
    public int MaxFailedAttempts { get; set; } = 5;

    public int DurationMinutes { get; set; } = 15;
}

/// <summary>
/// Per-client-IP limit on the endpoints that check a secret: the login, TOTP and device-code pages and the token
/// endpoint. Complements <see cref="LockoutOptions"/>, which cannot see guessing spread across many accounts.
/// Behind a proxy the client IP is only right once <c>Proxy:UseForwardedHeaders</c> is configured.
/// </summary>
public sealed class RateLimitOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Requests allowed per IP per <see cref="WindowSeconds"/>, per endpoint group.</summary>
    public int PermitLimit { get; set; } = 20;

    public int WindowSeconds { get; set; } = 60;
}

public sealed class RegistrationOptions
{
    /// <summary>Whether <c>/Register</c> accepts sign-ups at all. Off hides the page and the link to it.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Only accept registrations that carry a valid invitation; open sign-ups are refused.</summary>
    public bool RequireInvitation { get; set; }
}

public sealed class InvitationOptions
{
    /// <summary>
    /// A registration carrying a valid invitation creates an Active account, skipping the review queue.
    /// Off puts invited registrations in the queue like any other. Exactly the meaning
    /// <see cref="CertificateOptions.AutoRegister"/> has for a valid client certificate.
    /// </summary>
    public bool AutoRegister { get; set; } = true;
}

public sealed class PasskeyOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// WebAuthn relying party id — a registrable domain that the browser origin is equal to or a subdomain of.
    /// Null derives it from the request host, which is right for a single-host deployment. Set it to the parent
    /// domain to share passkeys across subdomains. Changing it invalidates every registered passkey.
    /// </summary>
    public string? RelyingPartyId { get; set; }

    /// <summary>Name the authenticator shows to the user when saving the passkey.</summary>
    public string RelyingPartyName { get; set; } = "AuthHoc";

    /// <summary>
    /// Origins accepted in clientDataJSON. Empty derives the origin from the request, which is correct behind a
    /// correctly configured proxy; list them explicitly when the browser sees a different origin than the app does.
    /// </summary>
    public List<string> Origins { get; set; } = [];

    /// <summary>How long a ceremony challenge stays usable.</summary>
    public int ChallengeLifetimeSeconds { get; set; } = 300;

    /// <summary>
    /// Demand that the authenticator verified the user (PIN, biometric) rather than merely detecting presence.
    /// Off means "preferred": verification is requested and recorded in <c>amr</c>, but not required.
    /// </summary>
    public bool RequireUserVerification { get; set; }
}

public sealed class PasswordOptions
{
    public int MinLength { get; set; } = 12;
}

public enum CertificateMode
{
    None,
    /// <summary>TLS terminates at Kestrel; certificate read from the connection.</summary>
    Kestrel,
    /// <summary>TLS terminates at a proxy; certificate (or subject + verify assertion) arrives in headers.</summary>
    Header,
}

public sealed class CertificateOptions
{
    public CertificateMode Mode { get; set; } = CertificateMode.None;
    public CertificateHeaderNames Headers { get; set; } = new();
    public string VerifySuccessValue { get; set; } = "SUCCESS";

    /// <summary>PEM bundle file, or directory of .pem/.crt files, forming the trust anchors for client certs.</summary>
    public string? TrustStore { get; set; }

    /// <summary>Check revocation (CRL/OCSP) while building the chain. Off by default: ad-hoc CAs rarely publish either.</summary>
    public bool CheckRevocation { get; set; }

    /// <summary>Accept Subject + Verify headers without a full certificate. Only safe behind a trusted proxy.</summary>
    public bool TrustSubjectAssertion { get; set; }

    /// <summary>A valid, unknown certificate creates an Active user. Off → user is created PendingReview.</summary>
    public bool AutoRegister { get; set; }

    /// <summary>
    /// With <see cref="AutoRegister"/> off: a valid, unknown certificate whose email domain is listed creates an Active
    /// user anyway; others still queue. The email is the one the CA attested (SAN <c>rfc822Name</c>, else the
    /// subject's <c>emailAddress</c>) — never one a user typed, which nothing verifies. Matched exactly, ignoring case:
    /// <c>example.com</c> does not admit <c>mail.example.com</c>; list both to allow both.
    /// </summary>
    public List<string> AutoRegisterEmailDomains { get; set; } = [];
}

public sealed class CertificateHeaderNames
{
    public string Certificate { get; set; } = "X-SSL-Client-Cert";
    public string Subject { get; set; } = "X-SSL-Client-S-DN";
    public string Verify { get; set; } = "X-SSL-Client-Verify";
}
