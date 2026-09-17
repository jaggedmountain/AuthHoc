using AuthHoc.Pages;
using AuthHoc.Pages.Logout;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

public class LogoutAndIndexModelTests
{
    [Fact]
    public async Task Logout_post_signs_out_the_cookie_scheme_and_lands_on_the_start_page()
    {
        var model = new LogoutModel();
        var auth = PageTest.Host(model, PageTest.SignedIn());

        var result = await model.OnPostAsync();

        await auth.Received(1).SignOutAsync(model.HttpContext, AuthHocSchemes.Cookie, Arg.Any<AuthenticationProperties?>());
        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Index");
    }

    [Fact]
    public void Logout_get_reports_session_state()
    {
        var signedIn = new LogoutModel();
        PageTest.Host(signedIn, PageTest.SignedIn());
        signedIn.SignedIn.Should().BeTrue();

        var anonymous = new LogoutModel();
        PageTest.Host(anonymous);
        anonymous.SignedIn.Should().BeFalse();
    }

    [Fact]
    public void Index_redirects_signed_in_users_to_account()
    {
        var model = new IndexModel();
        PageTest.Host(model, PageTest.SignedIn());

        model.OnGet().Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Account/Index");
    }

    [Fact]
    public void Index_renders_landing_for_anonymous_users()
    {
        var model = new IndexModel();
        PageTest.Host(model);

        model.OnGet().Should().BeOfType<PageResult>();
    }
}
