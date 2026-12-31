using AuthHoc.Data;
using AuthHoc.Pages.Login;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

public class LoginTotpModelTests
{
    private readonly ITotpService _totp = Substitute.For<ITotpService>();
    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly EphemeralDataProtectionProvider _protection = new();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly AuthHoc.Authentication.AuthenticationOptions _authentication = new();
    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly User _alice = Builders.AUser().WithId("u1").WithTotp("protected").Build();

    private LoginTotpModel Model(string code = "123456")
    {
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(PageTest.SignedIn(amr: ["pwd", "otp"]));
        return new LoginTotpModel(_totp, _principals, _db, _protection, _authentication, _time) { Code = code };
    }

    /// <summary>Issues a challenge exactly as the password step would, and returns the Cookie header to replay it.</summary>
    private string ChallengeCookie(string userId = "u1", string? returnUrl = "/oidc/authorize?x=1", DateTimeOffset? issuedAt = null)
    {
        var issuing = new DefaultHttpContext();
        TotpChallengeCookie.Issue(issuing, _protection, new TotpChallenge(userId, returnUrl, issuedAt ?? _time.GetUtcNow()));
        var header = issuing.Response.Headers.SetCookie.ToString();
        return header[..header.IndexOf(';')];
    }

    private IAuthenticationService Host(LoginTotpModel model, string? cookie) =>
        PageTest.Host(model, request: r => { if (cookie is not null) r.Headers.Cookie = cookie; });

    [Fact]
    public void Get_without_challenge_redirects_to_login()
    {
        var model = Model();
        Host(model, cookie: null);

        model.OnGet().Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
    }

    [Fact]
    public void Get_with_challenge_renders()
    {
        var model = Model();
        Host(model, ChallengeCookie());

        model.OnGet().Should().BeOfType<PageResult>();
    }

    [Fact]
    public async Task Post_without_challenge_redirects_to_login_and_never_verifies()
    {
        var model = Model();
        var auth = Host(model, cookie: null);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
        _totp.DidNotReceiveWithAnyArgs().Verify(default!, default!, default);
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("")]
    public async Task Post_with_unreadable_cookie_redirects_to_login(string raw)
    {
        var model = Model();
        Host(model, $"{TotpChallengeCookie.Name}={raw}");

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
    }

    [Fact]
    public async Task Expired_challenge_is_rejected()
    {
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        var cookie = ChallengeCookie(issuedAt: _time.GetUtcNow());
        _time.Advance(TotpChallengeCookie.Lifetime + TimeSpan.FromSeconds(1));
        var model = Model();
        Host(model, cookie);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
        _totp.DidNotReceiveWithAnyArgs().Verify(default!, default!, default);
    }

    [Fact]
    public async Task Valid_code_signs_in_with_pwd_and_otp_then_redirects_to_return_url()
    {
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        _totp.Verify(Arg.Is<User>(u => u.Id == "u1"), "123456", _time.GetUtcNow()).Returns(true);
        var model = Model();
        var auth = Host(model, ChallengeCookie());

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?x=1");
        _principals.Received(1).Create(Arg.Is<User>(u => u.Id == "u1"), Arg.Is<IEnumerable<string>>(a => a.SequenceEqual(new[] { "pwd", "otp" })), _time.GetUtcNow(), Arg.Any<string>());
        await auth.Received(1).SignInAsync(model.HttpContext, AuthHocSchemes.Cookie, Arg.Any<System.Security.Claims.ClaimsPrincipal>(), Arg.Any<AuthenticationProperties>());
        model.HttpContext.Response.Headers.SetCookie.ToString().Should().StartWith(TotpChallengeCookie.Name + "=").And.ContainEquivalentOf("expires=", "the challenge cookie is cleared after use");
    }

    [Fact]
    public async Task Non_local_return_url_inside_the_challenge_is_still_rejected()
    {
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        _totp.Verify(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>()).Returns(true);
        var model = Model();
        Host(model, ChallengeCookie(returnUrl: "https://evil.example"));

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be(LocalReturnUrl.DefaultAfterSignIn);
    }

    [Fact]
    public async Task Wrong_code_shows_error_and_keeps_the_challenge()
    {
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        _totp.Verify(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>()).Returns(false);
        var model = Model();
        var auth = Host(model, ChallengeCookie());

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Be(LoginTotpModel.InvalidCode);
        model.Code.Should().BeEmpty();
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
        model.HttpContext.Response.Headers.SetCookie.Should().BeEmpty("a retry must be possible");
    }

    [Fact]
    public async Task Challenge_for_a_user_without_totp_is_discarded()
    {
        var noTotp = Builders.AUser().WithId("u2").Build();
        _db.Users.Add(noTotp);
        await _db.SaveChangesAsync();
        var model = Model();
        Host(model, ChallengeCookie(userId: "u2"));

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Index");
        _totp.DidNotReceiveWithAnyArgs().Verify(default!, default!, default);
    }

    [Fact]
    public async Task Repeated_wrong_codes_lock_the_account_and_drop_the_challenge()
    {
        _authentication.Lockout.MaxFailedAttempts = 2;
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        _totp.Verify(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>()).Returns(false);
        var cookie = ChallengeCookie();

        var first = Model();
        Host(first, cookie);
        await first.OnPostAsync(CancellationToken.None);
        PageTest.ModelErrors(first).Should().ContainSingle().Which.Should().Be(LoginTotpModel.InvalidCode);

        var second = Model();
        Host(second, cookie);
        await second.OnPostAsync(CancellationToken.None);

        PageTest.ModelErrors(second).Should().ContainSingle().Which.Should().Be(LoginTotpModel.LockedOut);
        second.HttpContext.Response.Headers.SetCookie.ToString().Should().StartWith(TotpChallengeCookie.Name + "=").And.ContainEquivalentOf("expires=");
        (await _db.Users.FindAsync("u1"))!.LockoutEndsAt.Should().NotBeNull();
    }

    [Fact]
    public async Task A_locked_account_is_refused_even_with_a_valid_code()
    {
        _alice.LockoutEndsAt = _time.GetUtcNow().AddMinutes(5);
        _db.Users.Add(_alice);
        await _db.SaveChangesAsync();
        _totp.Verify(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>()).Returns(true);
        var model = Model();
        var auth = Host(model, ChallengeCookie());

        await model.OnPostAsync(CancellationToken.None);

        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Be(LoginTotpModel.LockedOut);
        _totp.DidNotReceiveWithAnyArgs().Verify(default!, default!, default);
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
    }
}
