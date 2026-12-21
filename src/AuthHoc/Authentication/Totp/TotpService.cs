using System.Security.Cryptography;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using QRCoder;

namespace AuthHoc.Authentication;

/// <summary>Verification against the user's protected secret; enrollment produces a fresh secret, URI and SVG QR.</summary>
public sealed class TotpService(AuthHocDbContext db, TotpSecretProtector protector, TimeProvider time) : ITotpService
{
    public bool Verify(User user, string code, DateTimeOffset now)
    {
        if (!user.TotpEnabled || string.IsNullOrEmpty(user.TotpSecretProtected))
            return false;

        var key = Base32.Decode(protector.Unprotect(user.TotpSecretProtected));
        if (!Totp.Verify(key, code, now, out var step) || step <= (user.LastTotpCounter ?? long.MinValue))
            return false;

        user.LastTotpCounter = step;
        return true;
    }

    public TotpEnrollment BeginEnrollment(User user, string issuer)
    {
        var secret = Base32.Encode(RandomNumberGenerator.GetBytes(Totp.SecretBytes));
        var uri = OtpAuthUri.Build(issuer, user.Username, secret);
        return new TotpEnrollment(secret, uri, RenderQr(uri));
    }

    /// <exception cref="InvalidTotpCodeException">When <paramref name="code"/> does not match <paramref name="secret"/>.</exception>
    public async Task ConfirmEnrollmentAsync(User user, string secret, string code, CancellationToken ct)
    {
        if (!Totp.Verify(Base32.Decode(secret), code, time.GetUtcNow(), out var step))
            throw new InvalidTotpCodeException();

        var protectedSecret = protector.Protect(secret);
        var stored = await db.Users.SingleAsync(u => u.Id == user.Id, ct);
        foreach (var target in new[] { stored, user }.Distinct())
        {
            target.TotpSecretProtected = protectedSecret;
            target.TotpEnabled = true;
            // The confirming code is spent: it cannot also serve as the next sign-in's second factor.
            target.LastTotpCounter = step;
        }
        await db.SaveChangesAsync(ct);
    }

    private static string RenderQr(string uri)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.M);
        return new SvgQRCode(data).GetGraphic(4);
    }
}
