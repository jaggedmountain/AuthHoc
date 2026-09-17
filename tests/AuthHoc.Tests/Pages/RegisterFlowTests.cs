using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Data;
using AuthHoc.Pages.Register;
using AuthHoc.Tests.Admin;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// The whole loop over HTTP: an admin mints an invitation, someone registers with it and is signed straight in,
/// and someone without one lands in the review queue for an admin to approve.
/// </summary>
public class RegisterFlowTests : IDisposable
{
    private static readonly Regex TokenPattern =
        new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"", RegexOptions.Compiled);

    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly RegistrationOptions _registration = new();
    private readonly InvitationOptions _invitations = new();
    private readonly AppFactory _factory;

    public RegisterFlowTests()
    {
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(call => AuthenticatedRenderTests.Principal(
                call.Arg<User>(), call.Arg<IEnumerable<string>>(), call.Arg<DateTimeOffset>(), call.Arg<string>()));

        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddSingleton(_principals);
                s.RemoveAll<RegistrationOptions>().AddSingleton(_registration);
                s.RemoveAll<InvitationOptions>().AddSingleton(_invitations);
                s.AddTestScheme(AuthHocSchemes.Bearer);
                s.AddTestPolicy(AuthHocPolicies.Admin, AuthHocSchemes.Bearer);
                // AddTestScheme makes its scheme the default; the browser half of these tests needs the cookie
                // back as the default. The Admin policy names the bearer scheme explicitly, so it still works.
                s.Configure<Microsoft.AspNetCore.Authentication.AuthenticationOptions>(o =>
                {
                    o.DefaultAuthenticateScheme = AuthHocSchemes.Cookie;
                    o.DefaultChallengeScheme = AuthHocSchemes.Cookie;
                });
            },
        };
    }

    public void Dispose() => _factory.Dispose();

    private HttpClient NewClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    /// <summary>Mints an invitation through the Admin API and returns its token.</summary>
    private async Task<string> MintAsync(object body)
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add(TestAuth.HeaderName, AdminTestHost.AdminClaims);

        var response = await admin.PostAsJsonAsync("/api/admin/invitations", body);
        response.StatusCode.Should().Be(HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
    }

    private static async Task<HttpResponseMessage> RegisterAsync(
        HttpClient client, string username, string? invite = null, string password = "correct horse battery")
    {
        var token = TokenPattern.Match(await client.GetStringAsync("/Register")).Groups[1].Value;
        var form = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["Username"] = username,
            ["Password"] = password,
            ["Confirm"] = password,
        };
        if (invite is not null)
            form["Invite"] = invite;

        return await client.PostAsync("/Register", new FormUrlEncodedContent(form));
    }

    private async Task<User?> StoredAsync(string username)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        return await Task.FromResult(db.Users.SingleOrDefault(u => u.Username == username));
    }

    [Fact]
    public async Task An_invited_registration_is_approved_already_and_signs_straight_in()
    {
        var token = await MintAsync(new { uses = 1, label = "for Bob" });
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "bob", token);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Be("/Account");
        response.Headers.GetValues("Set-Cookie").Should().Contain(c => c.StartsWith("AuthHoc.Session"));

        var bob = await StoredAsync("bob");
        bob!.Status.Should().Be(UserStatus.Active);
        bob.InvitationId.Should().NotBeNull();

        // The session it minted really works.
        (await browser.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task An_uninvited_registration_waits_in_the_review_queue()
    {
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "carol");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Be("/Login/Pending");
        response.Headers.Contains("Set-Cookie").Should().BeFalse("a queued account is not signed in");
        (await StoredAsync("carol"))!.Status.Should().Be(UserStatus.PendingReview);

        // And an admin sees them in the queue.
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add(TestAuth.HeaderName, AdminTestHost.AdminClaims);
        var queue = await admin.GetFromJsonAsync<JsonElement>("/api/admin/review");
        queue.EnumerateArray().Select(u => u.GetProperty("username").GetString()).Should().Contain("carol");
    }

    [Fact]
    public async Task A_single_use_invitation_cannot_be_shared()
    {
        var token = await MintAsync(new { uses = 1 });

        using (var first = NewClient())
            (await RegisterAsync(first, "dave", token)).Headers.Location!.ToString().Should().Be("/Account");

        using var second = NewClient();
        var response = await RegisterAsync(second, "erin", token);

        response.StatusCode.Should().Be(HttpStatusCode.OK, "the form comes back with the error");
        (await response.Content.ReadAsStringAsync()).Should().Contain("already been used");
        (await StoredAsync("erin")).Should().BeNull();
    }

    [Fact]
    public async Task A_multi_use_invitation_covers_exactly_its_use_count()
    {
        var token = await MintAsync(new { uses = 2 });

        foreach (var name in (string[])["frank", "grace"])
        {
            using var client = NewClient();
            (await RegisterAsync(client, name, token)).Headers.Location!.ToString().Should().Be("/Account");
        }

        using var third = NewClient();
        var response = await RegisterAsync(third, "heidi", token);
        (await response.Content.ReadAsStringAsync()).Should().Contain("already been used");

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Invitations.Single().UsesRemaining.Should().Be(0);
    }

    [Fact]
    public async Task A_revoked_invitation_stops_working_immediately()
    {
        var token = await MintAsync(new { uses = 10 });

        using (var admin = _factory.CreateClient())
        {
            admin.DefaultRequestHeaders.Add(TestAuth.HeaderName, AdminTestHost.AdminClaims);
            var list = await admin.GetFromJsonAsync<JsonElement>("/api/admin/invitations");
            var id = list.EnumerateArray().First().GetProperty("id").GetString();
            (await admin.PostAsync($"/api/admin/invitations/{id}/revoke", null)).StatusCode.Should().Be(HttpStatusCode.OK);
        }

        using var browser = NewClient();
        var response = await RegisterAsync(browser, "ivan", token);

        (await response.Content.ReadAsStringAsync()).Should().Contain("no longer valid");
        (await StoredAsync("ivan")).Should().BeNull();
    }

    [Fact]
    public async Task A_made_up_code_is_refused_without_falling_back_to_the_queue()
    {
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "judy", "totally-made-up-code");

        (await response.Content.ReadAsStringAsync()).Should().Contain("not valid");
        (await StoredAsync("judy")).Should().BeNull("a wrong code is an error, not a silent downgrade");
    }

    [Fact]
    public async Task An_invitation_link_prefills_the_code()
    {
        var token = await MintAsync(new { uses = 1 });
        using var browser = NewClient();

        var page = await browser.GetStringAsync($"/Register?invite={token}");

        page.Should().Contain(token);
    }

    [Fact]
    public async Task Turning_off_invitation_auto_register_queues_invited_registrations_too()
    {
        _invitations.AutoRegister = false;
        var token = await MintAsync(new { uses = 1 });
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "kate", token);

        response.Headers.Location!.ToString().Should().Be("/Login/Pending");
        (await StoredAsync("kate"))!.Status.Should().Be(UserStatus.PendingReview);
    }

    [Fact]
    public async Task An_invitation_only_server_refuses_uninvited_sign_ups()
    {
        _registration.RequireInvitation = true;
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "lena");

        (await response.Content.ReadAsStringAsync()).Should().Contain("invitation is required");
        (await StoredAsync("lena")).Should().BeNull();
    }

    [Fact]
    public async Task Registration_can_be_switched_off_entirely()
    {
        _registration.Enabled = false;
        using var browser = NewClient();

        (await browser.GetAsync("/Register")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await browser.GetStringAsync("/Login")).Should().NotContain("/Register");
    }

    [Fact]
    public async Task The_login_page_points_newcomers_at_registration()
    {
        using var browser = NewClient();

        (await browser.GetStringAsync("/Login")).Should().Contain("/Register");
    }

    [Fact]
    public async Task A_taken_username_is_reported_on_the_form()
    {
        using var first = NewClient();
        await RegisterAsync(first, "mallory");

        using var second = NewClient();
        var response = await RegisterAsync(second, "mallory");

        (await response.Content.ReadAsStringAsync()).Should().Contain(RegisterModel.UsernameTaken);
    }

    [Fact]
    public async Task A_password_that_fails_the_policy_is_rejected_before_anything_is_created()
    {
        using var browser = NewClient();

        var response = await RegisterAsync(browser, "nina", password: "short");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).Should().Contain("at least");
        (await StoredAsync("nina")).Should().BeNull();
    }

    [Fact]
    public async Task Mismatched_confirmation_is_rejected()
    {
        using var browser = NewClient();
        var token = TokenPattern.Match(await browser.GetStringAsync("/Register")).Groups[1].Value;

        var response = await browser.PostAsync("/Register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["Username"] = "olive",
            ["Password"] = "correct horse battery",
            ["Confirm"] = "something else entirely",
        }));

        (await response.Content.ReadAsStringAsync()).Should().Contain("do not match");
        (await StoredAsync("olive")).Should().BeNull();
    }

    [Fact]
    public async Task Registering_without_an_antiforgery_token_is_refused()
    {
        using var browser = NewClient();

        var response = await browser.PostAsync("/Register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = "peggy",
            ["Password"] = "correct horse battery",
            ["Confirm"] = "correct horse battery",
        }));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}
