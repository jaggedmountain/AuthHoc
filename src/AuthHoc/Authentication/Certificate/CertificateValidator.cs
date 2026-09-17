using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Authentication;

/// <summary>
/// Chain-validates a client certificate against the configured <see cref="TrustStore"/> only (no system roots),
/// at the <see cref="TimeProvider"/>'s current time. Revocation is checked only when
/// <see cref="CertificateOptions.CheckRevocation"/> is on.
/// </summary>
public sealed class CertificateValidator(TrustStore trustStore, CertificateOptions options, TimeProvider time)
{
    private static readonly Oid ClientAuthentication = new("1.3.6.1.5.5.7.3.2");

    public CertificateValidationResult Validate(X509Certificate2 certificate)
    {
        if (trustStore.Count == 0)
            return CertificateValidationResult.Invalid("no trust anchors configured");

        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(trustStore.Certificates);
        policy.RevocationMode = options.CheckRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        policy.VerificationTime = time.GetUtcNow().UtcDateTime;
        policy.ApplicationPolicy.Add(ClientAuthentication);

        if (chain.Build(certificate))
            return CertificateValidationResult.Valid;

        var reasons = chain.ChainStatus
            .Select(s => string.IsNullOrWhiteSpace(s.StatusInformation) ? s.Status.ToString() : s.StatusInformation.Trim())
            .Distinct();
        return CertificateValidationResult.Invalid(string.Join("; ", reasons));
    }
}
