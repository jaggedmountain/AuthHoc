using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Authentication;

/// <summary>
/// Reads a client certificate from a proxy header. Accepts PEM (newlines or spaces between lines),
/// URL-encoded PEM (nginx <c>$ssl_client_escaped_cert</c>) and bare base64 DER.
/// </summary>
public static class CertificateHeaderParser
{
    private const string Begin = "-----BEGIN CERTIFICATE-----";
    private const string End = "-----END CERTIFICATE-----";

    public static bool TryParse(string? headerValue, [NotNullWhen(true)] out X509Certificate2? certificate)
    {
        certificate = null;
        if (string.IsNullOrWhiteSpace(headerValue))
            return false;

        try
        {
            certificate = X509CertificateLoader.LoadCertificate(ToDer(headerValue));
            return true;
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    private static byte[] ToDer(string value)
    {
        var text = value.Trim();
        if (!text.Contains(Begin, StringComparison.Ordinal) && text.Contains('%'))
            text = Uri.UnescapeDataString(text);

        var begin = text.IndexOf(Begin, StringComparison.Ordinal);
        if (begin >= 0)
        {
            var bodyStart = begin + Begin.Length;
            var end = text.IndexOf(End, bodyStart, StringComparison.Ordinal);
            text = end < 0 ? text[bodyStart..] : text[bodyStart..end];
        }

        return Convert.FromBase64String(string.Concat(text.Where(c => !char.IsWhiteSpace(c))));
    }
}
