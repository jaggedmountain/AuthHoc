using AuthHoc.Domain;

namespace AuthHoc.Oidc.Tokens;

/// <summary>
/// The <c>acr</c> an ID token reports, derived from the sign-in's <c>amr</c>. OIDC defines no portable values beyond
/// <c>"0"</c>, so these are AuthHoc's own, advertised in discovery as <c>acr_values_supported</c>. <c>acr_values</c>
/// in a request is voluntary (Core §3.1.2.1): the token reports what actually happened rather than refusing.
/// </summary>
public static class Acr
{
    public const string SingleFactor = "urn:authhoc:acr:single-factor";
    public const string MultiFactor = "urn:authhoc:acr:multi-factor";

    public static readonly IReadOnlyList<string> Supported = [SingleFactor, MultiFactor];

    /// <summary>Methods that are a factor in their own right. Presence tests and <c>pending</c> are not.</summary>
    private static readonly HashSet<string> Factors = new(StringComparer.Ordinal)
    {
        Constants.Amr.Password, Constants.Amr.Otp, Constants.Amr.X509, Constants.Amr.SoftwareKey,
    };

    /// <summary>
    /// Multi-factor when the authenticator said so (<c>mfa</c>: a passkey that verified a PIN or biometric) or two
    /// distinct factors were used (password plus authenticator code). Null when the methods are unknown.
    /// </summary>
    public static string? From(IReadOnlyCollection<string>? amr)
    {
        if (amr is null || amr.Count == 0)
            return null;

        return amr.Contains(Constants.Amr.MultiFactor) || amr.Count(Factors.Contains) >= 2 ? MultiFactor : SingleFactor;
    }
}
