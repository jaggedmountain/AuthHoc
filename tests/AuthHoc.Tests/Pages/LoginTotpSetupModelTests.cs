using AuthHoc.Data;
using AuthHoc.Pages.Login;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using NSubstitute.ExceptionExtensions;

namespace AuthHoc.Tests.Pages;

/// <summary>Enrollment during sign-in, under <c>Authentication:RequireTotp</c>.</summary>
public class LoginTotpSetupModelTests
{
    private static readonly TotpEnrollment Enrollment = new("JBSWY3DPEHPK3PXP", "otpauth://totp/x", "<svg/>");

    private readonly ITotpService _totp = Substitute.For<ITotpService>();
    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly EphemeralDataProtectionProvider _protection = new();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly AuthHoc.Authentication.AuthenticationOptions _options = new() { RequireTotp = true };

    public LoginTotpSetupModelTests()
    {
        _db.Users.Add(Builders.AUser().WithId("u1").WithUsername("bob").Build());                       // no TOTP yet
        _db.Users.Add(Builders.AUser().WithId("u2").WithUsername("eve").WithTotp("protected").Build()); // already enrolled
        _db.SaveChanges();
        _totp.BeginEnrollment(Arg.Any<User>(), Arg.Any<string>()).Returns(Enrollment);
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(PageTest.SignedIn(amr: ["pwd", "otp"]));
    }

    private LoginTotpSetupModel Model(string? code = "123456") =>
        new(_totp, _principals, _db, _protection, _options, _time) { Secret = Enrollment.Secret, Code = code };

    /// <summary>A challenge exactly as the password step issues it, as a Cookie header.</summary>
    private string ChallengeCookie(string userId = "u1")
    {
        var issuing = new DefaultHttpContext();
        TotpChallengeCookie.Issue(issuing, _protection, new TotpChallenge(userId, "/oidc/authorize?x=1", _time.GetUtcNow()));
        var header = issuing.Response.Headers.SetCookie.ToString();
        return header[..header.IndexOf(';')];
    }

    private IAuthenticationService Host(LoginTotpSetupModel model, string? cookie) =>
        PageTest.Host(model, request: r => { if (cookie is not null) r.Headers.Cookie = cookie; });

    [Fact]
    public async Task Without_a_challenge_it_goes_back_to_the_password_step()
    {
        var model = Model();
        Host(model, cookie: null);

        (await model.OnGetAsync(default)).Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
    }

    [Fact]
    public async Task When_totp_is_not_required_it_is_not_reachable()
    {
        _options.RequireTotp = false;
        var model = Model();
        Host(model, ChallengeCookie());

        (await model.OnGetAsync(default)).Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
    }

    [Fact]
    public async Task An_already_enrolled_user_is_sent_to_the_code_step_never_re_enrolled()
    {
        var model = Model();
        Host(model, ChallengeCookie("u2"));

        (await model.OnPostConfirmAsync(default)).Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Totp");
        await _totp.DidNotReceiveWithAnyArgs().ConfirmEnrollmentAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Get_presents_a_fresh_enrollment()
    {
        var model = Model();
        Host(model, ChallengeCookie());

        (await model.OnGetAsync(default)).Should().BeOfType<PageResult>();
        model.Form!.Enrollment.Should().Be(Enrollment);
        model.Secret.Should().Be(Enrollment.Secret);
    }

    [Fact]
    public async Task A_correct_code_enrols_and_signs_in_with_both_factors()
    {
        var model = Model();
        var auth = Host(model, ChallengeCookie());

        var result = await model.OnPostConfirmAsync(default);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?x=1");
        await _totp.Received(1).ConfirmEnrollmentAsync(Arg.Is<User>(u => u.Id == "u1"), Enrollment.Secret, "123456", Arg.Any<CancellationToken>());
        _principals.Received(1).Create(Arg.Is<User>(u => u.Id == "u1"), Arg.Is<IEnumerable<string>>(a => a.SequenceEqual(new[] { "pwd", "otp" })), _time.GetUtcNow(), Arg.Any<string>());
        await auth.Received(1).SignInAsync(model.HttpContext, AuthHocSchemes.Cookie, Arg.Any<System.Security.Claims.ClaimsPrincipal>(), Arg.Any<AuthenticationProperties>());
    }

    [Fact]
    public async Task A_wrong_code_shows_the_error_and_signs_nobody_in()
    {
        _totp.ConfirmEnrollmentAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Throws(new InvalidTotpCodeException());
        var model = Model();
        var auth = Host(model, ChallengeCookie());

        (await model.OnPostConfirmAsync(default)).Should().BeOfType<PageResult>();

        model.ModelState[string.Empty]!.Errors.Should().ContainSingle().Which.ErrorMessage.Should().Be(LoginTotpSetupModel.ConfirmFailed);
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
    }
}
