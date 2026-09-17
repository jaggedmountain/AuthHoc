namespace AuthHoc.Authentication;

public sealed class AuthenticationOptions
{
    public int CookieLifetimeMinutes { get; set; } = 480;
    public PasswordOptions Password { get; set; } = new();
    public CertificateOptions Certificate { get; set; } = new();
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
}

public sealed class CertificateHeaderNames
{
    public string Certificate { get; set; } = "X-SSL-Client-Cert";
    public string Subject { get; set; } = "X-SSL-Client-S-DN";
    public string Verify { get; set; } = "X-SSL-Client-Verify";
}
