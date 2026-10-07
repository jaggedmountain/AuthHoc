using AuthHoc.Data;
using AuthHoc.Pages.Account;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

public class AccountTotpModelTests
{
    private readonly AuthHoc.Authentication.AuthenticationOptions _auth = new();
    private readonly ITotpService _totp = Substitute.For<ITotpService>();
    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private static readonly TotpEnrollment Enrollment = new("JBSWY3DPEHPK3PXP", "otpauth://totp/AuthHoc:alice?secret=JBSWY3DPEHPK3PXP&issuer=AuthHoc", "<svg></svg>");

    private async Task<AccountTotpModel> Model(User user, string? secret = null, string? code = null)
    {
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        _totp.BeginEnrollment(Arg.Is<User>(u => u.Id == user.Id), AccountTotpModel.Issuer).Returns(Enrollment);
        var model = new AccountTotpModel(_totp, _db, _auth) { Secret = secret, Code = code };
        PageTest.Host(model, PageTest.SignedIn(sub: user.Id));
        return model;
    }

    [Fact]
    public async Task Get_begins_enrollment_when_totp_is_off()
    {
        var model = await Model(Builders.AUser().WithId("u1").Build());

        var result = await model.OnGetAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        model.Enabled.Should().BeFalse();
        model.Enrollment.Should().Be(Enrollment);
        model.Secret.Should().Be(Enrollment.Secret);
    }

    [Fact]
    public async Task Get_offers_disable_when_totp_is_on()
    {
        var model = await Model(Builders.AUser().WithId("u1").WithTotp("protected").Build());

        await model.OnGetAsync(CancellationToken.None);

        model.Enabled.Should().BeTrue();
        model.Enrollment.Should().BeNull();
        _totp.DidNotReceiveWithAnyArgs().BeginEnrollment(default!, default!);
    }

    [Fact]
    public async Task Get_for_a_principal_without_a_stored_user_is_not_found()
    {
        var model = new AccountTotpModel(_totp, _db, _auth);
        PageTest.Host(model, PageTest.SignedIn(sub: "ghost"));

        (await model.OnGetAsync(CancellationToken.None)).Should().BeOfType<NotFoundResult>();
    }

    [Fact]
    public async Task Confirm_passes_secret_and_code_through_and_redirects_when_enabled()
    {
        var model = await Model(Builders.AUser().WithId("u1").Build(), secret: Enrollment.Secret, code: "123456");
        _totp.ConfirmEnrollmentAsync(Arg.Is<User>(u => u.Id == "u1"), Enrollment.Secret, "123456", Arg.Any<CancellationToken>())
            .Returns(call => { call.Arg<User>().TotpEnabled = true; return Task.CompletedTask; });

        var result = await model.OnPostConfirmAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Account/Index");
    }

    [Fact]
    public async Task Confirm_that_throws_or_leaves_totp_off_re_renders_with_a_fresh_enrollment()
    {
        var silent = await Model(Builders.AUser().WithId("u1").Build(), secret: Enrollment.Secret, code: "000000");
        (await silent.OnPostConfirmAsync(CancellationToken.None)).Should().BeOfType<PageResult>();
        PageTest.ModelErrors(silent).Should().ContainSingle().Which.Should().Be(AccountTotpModel.ConfirmFailed);
        silent.Enrollment.Should().Be(Enrollment);

        var throwing = new AccountTotpModel(_totp, _db, _auth) { Secret = Enrollment.Secret, Code = "000000" };
        PageTest.Host(throwing, PageTest.SignedIn(sub: "u1"));
        _totp.ConfirmEnrollmentAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task>(_ => throw new InvalidTotpCodeException());
        (await throwing.OnPostConfirmAsync(CancellationToken.None)).Should().BeOfType<PageResult>();
        PageTest.ModelErrors(throwing).Should().ContainSingle().Which.Should().Be(AccountTotpModel.ConfirmFailed);
    }

    [Fact]
    public async Task Confirm_without_code_does_not_call_the_service()
    {
        var model = await Model(Builders.AUser().WithId("u1").Build(), secret: Enrollment.Secret, code: "");

        var result = await model.OnPostConfirmAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        await _totp.DidNotReceiveWithAnyArgs().ConfirmEnrollmentAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Disable_clears_secret_and_flag()
    {
        var model = await Model(Builders.AUser().WithId("u1").WithTotp("protected").Build());

        var result = await model.OnPostDisableAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Account/Index");
        var stored = await _db.Users.AsNoTracking().SingleAsync(u => u.Id == "u1");
        stored.TotpEnabled.Should().BeFalse();
        stored.TotpSecretProtected.Should().BeNull();
    }

    [Fact]
    public async Task Disable_is_refused_while_the_server_requires_totp()
    {
        _auth.RequireTotp = true;
        var model = await Model(Builders.AUser().WithId("u1").WithTotp("protected").Build());

        (await model.OnPostDisableAsync(CancellationToken.None)).Should().BeOfType<PageResult>();

        model.ModelState[string.Empty]!.Errors.Should().ContainSingle().Which.ErrorMessage.Should().Be(AccountTotpModel.RequiredByServer);
        (await _db.Users.AsNoTracking().SingleAsync(u => u.Id == "u1")).TotpEnabled.Should().BeTrue();
    }
}
