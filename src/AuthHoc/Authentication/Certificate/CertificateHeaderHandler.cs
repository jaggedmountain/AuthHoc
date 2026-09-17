using System.Security.Cryptography;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthHoc.Authentication;

/// <summary>
/// <c>Mode=Header</c>: the TLS-terminating proxy forwards the client certificate (or subject + verify assertion)
/// in headers. Only registered in that mode, so the headers are never trusted otherwise.
/// Order: certificate header → parse and chain-validate; else, when <see cref="CertificateOptions.TrustSubjectAssertion"/>,
/// subject header + verify header equal to <see cref="CertificateOptions.VerifySuccessValue"/>; else no result.
/// </summary>
public sealed class CertificateHeaderHandler(
    IOptionsMonitor<CertificateHeaderOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    CertificateOptions certificate,
    CertificateValidator validator,
    CertificateSignIn signIn)
    : AuthenticationHandler<CertificateHeaderOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var identity = ReadIdentity(out var failure);
        if (failure is not null)
        {
            Logger.LogWarning("Certificate header rejected: {Failure}", failure);
            return AuthenticateResult.Fail(failure);
        }
        if (identity is null)
            return AuthenticateResult.NoResult();

        var result = await signIn.SignInAsync(Context, identity, Context.RequestAborted);
        return result.Principal is null
            ? AuthenticateResult.Fail(result.Failure ?? "sign-in failed")
            : AuthenticateResult.Success(new AuthenticationTicket(result.Principal, Scheme.Name));
    }

    private CertificateIdentity? ReadIdentity(out string? failure)
    {
        failure = null;
        var headers = certificate.Headers;

        var raw = Header(headers.Certificate);
        if (!string.IsNullOrWhiteSpace(raw))
        {
            if (!CertificateHeaderParser.TryParse(raw, out var cert))
            {
                failure = "malformed certificate header";
                return null;
            }

            using (cert)
            {
                var validation = validator.Validate(cert);
                if (validation.IsValid)
                    return CertificateIdentity.FromCertificate(cert);
                failure = $"certificate chain invalid: {validation.Failure}";
                return null;
            }
        }

        if (!certificate.TrustSubjectAssertion)
            return null;

        var subject = Header(headers.Subject);
        if (string.IsNullOrWhiteSpace(subject) || !string.Equals(Header(headers.Verify), certificate.VerifySuccessValue, StringComparison.Ordinal))
            return null;

        try
        {
            return CertificateIdentity.FromSubject(subject);
        }
        catch (CryptographicException)
        {
            failure = "malformed subject header";
            return null;
        }
    }

    private string Header(string name) =>
        string.IsNullOrEmpty(name) ? string.Empty : Request.Headers[name].ToString();
}
