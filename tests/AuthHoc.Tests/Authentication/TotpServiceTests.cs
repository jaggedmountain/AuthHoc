using AuthHoc.Authentication;
using AuthHoc.Data;

namespace AuthHoc.Tests.Authentication;

public class TotpServiceTests
{
    private static readonly TotpSecretProtector Protector = new(TestKeys.Encryptor());
    private const string Secret = "JBSWY3DPEHPK3PXP";

    private static (TotpService Service, AuthHocDbContext Db) Setup(DateTimeOffset? now = null)
    {
        var db = DbContextFactory.Create();
        return (new TotpService(db, Protector, FakeTime.At(now)), db);
    }

    [Fact]
    public void BeginEnrollment_returns_base32_secret_uri_and_svg()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().WithUsername("alice@example.com").Build();

        var enrollment = service.BeginEnrollment(user, "Auth Hoc");

        enrollment.Secret.Should().MatchRegex("^[A-Z2-7]{32}$");
        Base32.Decode(enrollment.Secret).Should().HaveCount(20);
        enrollment.OtpAuthUri.Should().Be(
            $"otpauth://totp/Auth%20Hoc:alice%40example.com?secret={enrollment.Secret}&issuer=Auth%20Hoc&algorithm=SHA1&digits=6&period=30");
        enrollment.QrSvg.Should().StartWith("<svg").And.Contain("</svg>");
    }

    [Fact]
    public void BeginEnrollment_produces_a_fresh_secret_each_time()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().Build();

        service.BeginEnrollment(user, "AuthHoc").Secret.Should().NotBe(service.BeginEnrollment(user, "AuthHoc").Secret);
    }

    [Fact]
    public async Task ConfirmEnrollment_persists_protected_secret_and_enables_totp()
    {
        var (service, db) = Setup();
        var user = Builders.AUser().Build();
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var code = Totp.Compute(Base32.Decode(Secret), FakeTime.Epoch);

        await service.ConfirmEnrollmentAsync(user, Secret, code, CancellationToken.None);

        var stored = await db.Users.FindAsync(user.Id);
        stored!.TotpEnabled.Should().BeTrue();
        stored.TotpSecretProtected.Should().NotBeNullOrEmpty().And.NotBe(Secret);
        Protector.Unprotect(stored.TotpSecretProtected!).Should().Be(Secret);
    }

    [Fact]
    public async Task ConfirmEnrollment_with_wrong_code_throws_and_persists_nothing()
    {
        var (service, db) = Setup();
        var user = Builders.AUser().Build();
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var act = () => service.ConfirmEnrollmentAsync(user, Secret, "000000", CancellationToken.None);

        await act.Should().ThrowAsync<InvalidTotpCodeException>();
        (await db.Users.FindAsync(user.Id))!.TotpEnabled.Should().BeFalse();
    }

    [Fact]
    public void Verify_uses_the_users_protected_secret()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().WithTotp(Protector.Protect(Secret)).Build();
        var now = FakeTime.Epoch.AddMinutes(7);

        service.Verify(user, Totp.Compute(Base32.Decode(Secret), now), now).Should().BeTrue();
        service.Verify(user, "123456", now).Should().BeFalse();
    }

    [Fact]
    public void Verify_is_false_when_totp_is_not_enabled()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().Build();

        service.Verify(user, Totp.Compute(Base32.Decode(Secret), FakeTime.Epoch), FakeTime.Epoch).Should().BeFalse();
    }

    [Fact]
    public void A_code_is_accepted_once()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().WithTotp(Protector.Protect(Secret)).Build();
        var now = FakeTime.Epoch.AddMinutes(7);
        var code = Totp.Compute(Base32.Decode(Secret), now);

        service.Verify(user, code, now).Should().BeTrue();
        service.Verify(user, code, now.AddSeconds(10)).Should().BeFalse("the step was already used");
        user.LastTotpCounter.Should().Be(Totp.Counter(now));
    }

    [Fact]
    public void A_code_for_an_earlier_step_than_the_last_accepted_is_refused()
    {
        var (service, _) = Setup();
        var user = Builders.AUser().WithTotp(Protector.Protect(Secret)).Build();
        var now = FakeTime.Epoch.AddMinutes(7);
        var key = Base32.Decode(Secret);

        service.Verify(user, Totp.Compute(key, now), now).Should().BeTrue();
        // Still inside the ±1 window, but older than what was just accepted.
        service.Verify(user, Totp.Compute(key, now.AddSeconds(-Totp.StepSeconds)), now).Should().BeFalse();
        // The next step is fine.
        service.Verify(user, Totp.Compute(key, now.AddSeconds(Totp.StepSeconds)), now.AddSeconds(Totp.StepSeconds)).Should().BeTrue();
    }

    [Fact]
    public async Task The_code_that_confirmed_enrollment_cannot_also_sign_in()
    {
        var now = FakeTime.Epoch.AddMinutes(7);
        var (service, db) = Setup(now);
        var user = Builders.AUser().Build();
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var code = Totp.Compute(Base32.Decode(Secret), now);

        await service.ConfirmEnrollmentAsync(user, Secret, code, CancellationToken.None);

        service.Verify(user, code, now).Should().BeFalse();
    }
}
