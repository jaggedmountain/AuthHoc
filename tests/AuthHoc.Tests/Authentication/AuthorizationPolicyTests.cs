using System.Security.Claims;
using AuthHoc.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Authentication;

public class AuthorizationPolicyTests : IDisposable
{
    private readonly AppFactory _factory = new()
    {
        Settings = { ["Admin:Scope"] = "authhoc.admin" },
        ConfigureServices = services => services.AddTestScheme(AuthHocSchemes.Bearer),
    };

    private IAuthorizationService Authorization => _factory.Services.GetRequiredService<IAuthorizationService>();

    private static ClaimsPrincipal Bearer(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(c => new Claim(c.Type, c.Value)), AuthHocSchemes.Bearer, "sub", "role"));

    private static ClaimsPrincipal Session(string roles) =>
        new SessionPrincipalFactory().Create(Builders.AUser().WithRoles(roles).Build(), ["pwd"], FakeTime.Epoch, "sid");

    private async Task<bool> Allowed(ClaimsPrincipal user, string policy) =>
        (await Authorization.AuthorizeAsync(user, null, policy)).Succeeded;

    [Fact]
    public async Task Admin_allows_bearer_with_admin_scope_among_others()
    {
        (await Allowed(Bearer(("client_id", "svc"), ("scope", "api.read authhoc.admin")), AuthHocPolicies.Admin)).Should().BeTrue();
    }

    [Fact]
    public async Task Admin_denies_bearer_without_admin_scope()
    {
        (await Allowed(Bearer(("client_id", "svc"), ("scope", "api.read")), AuthHocPolicies.Admin)).Should().BeFalse();
        (await Allowed(Bearer(("client_id", "svc"), ("scope", "authhoc.administrator")), AuthHocPolicies.Admin)).Should().BeFalse();
    }

    [Fact]
    public async Task Admin_denies_bearer_carrying_an_admin_role_claim()
    {
        // Access tokens carry composed claims; a client-set role=admin must not escalate.
        (await Allowed(Bearer(("sub", "alice"), ("client_id", "spa"), ("role", "admin")), AuthHocPolicies.Admin)).Should().BeFalse();
    }

    [Fact]
    public async Task Admin_allows_session_with_admin_role_and_denies_without()
    {
        (await Allowed(Session("admin"), AuthHocPolicies.Admin)).Should().BeTrue();
        (await Allowed(Session("editor admin"), AuthHocPolicies.Admin)).Should().BeTrue();
        (await Allowed(Session("editor"), AuthHocPolicies.Admin)).Should().BeFalse();
        (await Allowed(Session(""), AuthHocPolicies.Admin)).Should().BeFalse();
    }

    [Fact]
    public async Task Admin_denies_anonymous()
    {
        (await Allowed(new ClaimsPrincipal(new ClaimsIdentity()), AuthHocPolicies.Admin)).Should().BeFalse();
    }

    [Fact]
    public async Task ClientApi_requires_client_id()
    {
        (await Allowed(Bearer(("client_id", "svc"), ("scope", "api.read")), AuthHocPolicies.ClientApi)).Should().BeTrue();
        (await Allowed(Bearer(("sub", "alice"), ("scope", "api.read")), AuthHocPolicies.ClientApi)).Should().BeFalse();
    }

    [Fact]
    public async Task UserApi_requires_sub_from_session_or_bearer()
    {
        (await Allowed(Session(""), AuthHocPolicies.UserApi)).Should().BeTrue();
        (await Allowed(Bearer(("sub", "alice"), ("client_id", "spa")), AuthHocPolicies.UserApi)).Should().BeTrue();
        (await Allowed(Bearer(("client_id", "svc")), AuthHocPolicies.UserApi)).Should().BeFalse();
    }

    [Fact]
    public async Task Policies_name_the_schemes_they_authenticate_with()
    {
        var provider = _factory.Services.GetRequiredService<IAuthorizationPolicyProvider>();

        (await provider.GetPolicyAsync(AuthHocPolicies.Admin))!.AuthenticationSchemes.Should().BeEquivalentTo([AuthHocSchemes.Bearer, AuthHocSchemes.Cookie]);
        (await provider.GetPolicyAsync(AuthHocPolicies.ClientApi))!.AuthenticationSchemes.Should().BeEquivalentTo([AuthHocSchemes.Bearer]);
        (await provider.GetPolicyAsync(AuthHocPolicies.UserApi))!.AuthenticationSchemes.Should().BeEquivalentTo([AuthHocSchemes.Cookie, AuthHocSchemes.Bearer]);
    }

    public void Dispose() => _factory.Dispose();
}
