using AuthHoc.Domain;

namespace AuthHoc.Authentication;

/// <summary>Whether a session's <c>amr</c> meets <see cref="AuthenticationOptions.RequireTotp"/>.</summary>
public static class SecondFactor
{
    /// <summary>
    /// An authenticator code, or a passkey that verified the user (<c>mfa</c>). Certificate sessions (<c>x509</c>)
    /// pass: whether a client certificate is enough is decided by the certificate configuration, not here.
    /// </summary>
    public static bool Satisfied(IEnumerable<string> amr) =>
        amr.Any(m => m is Constants.Amr.Otp or Constants.Amr.MultiFactor or Constants.Amr.X509);
}
