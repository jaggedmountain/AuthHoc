namespace AuthHoc.Authentication;

/// <summary>Builds the <c>otpauth://totp/</c> URI authenticator apps import from a QR code.</summary>
public static class OtpAuthUri
{
    public static string Build(string issuer, string username, string secretBase32) =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(username)}" +
        $"?secret={secretBase32}" +
        $"&issuer={Uri.EscapeDataString(issuer)}" +
        $"&algorithm=SHA1&digits={Totp.Digits}&period={Totp.StepSeconds}";
}
