using System.Security.Claims;
using AuthHoc.Pages.Login;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

public class LoginModelTests
{
    private readonly IPasswordSignIn _signIn = Substitute.For<IPasswordSignIn>();
    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly EphemeralDataProtectionProvider _protection = new();
    private readonly User _alice = Builders.AUser().WithId("u1").Build();
    private readonly ClaimsPrincipal _principal = PageTest.SignedIn();

    private LoginModel Model(string? returnUrl = null, string username = "alice", string password = "pw")
    {
        var model = new LoginModel(_signIn, _principals, _protection, new AuthHoc.Authentication.PasskeyOptions(), new AuthHoc.Authentication.RegistrationOptions(), FakeTime.At())
        {
            ReturnUrl = returnUrl,
            Username = username,
            Password = password,
        };
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>()).Returns(_principal);
        return model;
    }

    private void Verifies(SignInStatus status, User? user) =>
        _signIn.VerifyAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new SignInResult(user, status));

    [Fact]
    public async Task Ok_signs_in_with_pwd_amr_and_redirects_to_local_return_url()
    {
        Verifies(SignInStatus.Ok, _alice);
        var model = Model("/oidc/authorize?client_id=spa&scope=openid");
        var auth = PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?client_id=spa&scope=openid");
        _principals.Received(1).Create(_alice, Arg.Is<IEnumerable<string>>(a => a.SequenceEqual(new[] { "pwd" })), FakeTime.Epoch, Arg.Is<string>(s => s.Length == 32));
        await auth.Received(1).SignInAsync(model.HttpContext, AuthHocSchemes.Cookie, _principal, Arg.Is<AuthenticationProperties>(p => p.IsPersistent == false));
    }

    [Fact]
    public async Task Ok_without_return_url_lands_on_account()
    {
        Verifies(SignInStatus.Ok, _alice);
        var model = Model();
        PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be(LocalReturnUrl.DefaultAfterSignIn);
    }

    [Theory]
    [InlineData("https://evil.example/phish")]
    [InlineData("//evil.example/phish")]
    [InlineData("/\\evil.example")]
    [InlineData("javascript:alert(1)")]
    public async Task Ok_with_non_local_return_url_drops_it(string evil)
    {
        Verifies(SignInStatus.Ok, _alice);
        var model = Model(evil);
        PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be(LocalReturnUrl.DefaultAfterSignIn);
        model.ReturnUrl.Should().BeNull();
    }

    [Fact]
    public void Get_drops_non_local_return_url_and_keeps_local_one()
    {
        var evil = Model("https://evil.example");
        PageTest.Host(evil);
        evil.OnGet();
        evil.ReturnUrl.Should().BeNull();

        var local = Model("/Consent?client_id=spa");
        PageTest.Host(local);
        local.OnGet();
        local.ReturnUrl.Should().Be("/Consent?client_id=spa");
    }

    [Fact]
    public async Task Totp_required_issues_protected_cookie_and_redirects_to_totp_step_without_signing_in()
    {
        Verifies(SignInStatus.TotpRequired, _alice);
        var model = Model("/oidc/authorize?x=1");
        var auth = PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Totp");
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);

        var setCookie = model.HttpContext.Response.Headers.SetCookie.ToString();
        setCookie.Should().StartWith(TotpChallengeCookie.Name + "=");
        setCookie.Should().ContainEquivalentOf("httponly").And.ContainEquivalentOf("path=/Login").And.ContainEquivalentOf("max-age=300");

        var raw = PageTest.ResponseCookie(model, TotpChallengeCookie.Name)!;
        // Checked on the decoded bytes: the cookie text is base64url, and ~220 random base64url characters spell
        // "u1" about one time in twenty, which made this assertion fail intermittently. The plaintext JSON form
        // ("u1" in quotes) cannot appear in ciphertext by chance.
        System.Text.Encoding.UTF8.GetString(Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlDecode(raw))
            .Should().NotContain("\"u1\"", "the challenge must not be readable without the protector");

        var replay = new DefaultHttpContext();
        replay.Request.Headers.Cookie = $"{TotpChallengeCookie.Name}={raw}";
        var challenge = TotpChallengeCookie.Read(replay, _protection, FakeTime.At());
        challenge.Should().NotBeNull();
        challenge!.UserId.Should().Be("u1");
        challenge.ReturnUrl.Should().Be("/oidc/authorize?x=1");
        challenge.IssuedAt.Should().Be(FakeTime.Epoch);
    }

    [Fact]
    public async Task Totp_enrollment_required_issues_the_challenge_and_goes_to_setup_without_signing_in()
    {
        Verifies(SignInStatus.TotpEnrollmentRequired, _alice);
        var model = Model("/oidc/authorize?x=1");
        var auth = PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/TotpSetup");
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
        PageTest.ResponseCookie(model, TotpChallengeCookie.Name).Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Pending_review_redirects_to_pending_page()
    {
        Verifies(SignInStatus.PendingReview, _alice);
        var model = Model();
        var auth = PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Login/Pending");
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
    }

    [Theory]
    [InlineData(SignInStatus.InvalidCredentials, false)]
    [InlineData(SignInStatus.Disabled, true)]
    public async Task Invalid_credentials_and_disabled_show_the_same_generic_error(SignInStatus status, bool withUser)
    {
        Verifies(status, withUser ? _alice : null);
        var model = Model("/Consent");
        var auth = PageTest.Host(model);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Be(LoginModel.GenericFailure);
        model.Password.Should().BeEmpty();
        model.ReturnUrl.Should().Be("/Consent", "the user should be able to retry and still land in the right place");
        await auth.DidNotReceiveWithAnyArgs().SignInAsync(default!, default, default!, default);
    }

    [Fact]
    public async Task Invalid_form_does_not_call_the_verifier()
    {
        var model = Model(username: "", password: "");
        PageTest.Host(model);
        model.ModelState.AddModelError(nameof(LoginModel.Username), "Enter your username.");

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        await _signIn.DidNotReceiveWithAnyArgs().VerifyAsync(default!, default!, default);
    }

    [Fact]
    public async Task Username_is_trimmed_before_verification()
    {
        Verifies(SignInStatus.Ok, _alice);
        var model = Model(username: "  alice ");
        PageTest.Host(model);

        await model.OnPostAsync(CancellationToken.None);

        await _signIn.Received(1).VerifyAsync("alice", "pw", Arg.Any<CancellationToken>());
    }
}
