using System.Security.Claims;
using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class SessionPrincipalFactoryTests
{
    private static readonly SessionPrincipalFactory Factory = new();

    [Fact]
    public void Emits_sub_name_auth_time_sid_amr_and_roles()
    {
        var user = Builders.AUser().WithId("u1").WithUsername("alice").WithRoles("admin editor").Build();

        var principal = Factory.Create(user, ["pwd", "otp"], FakeTime.Epoch, "sid-1");

        principal.FindFirstValue("sub").Should().Be("u1");
        principal.FindFirstValue("name").Should().Be("alice");
        principal.FindFirstValue("sid").Should().Be("sid-1");
        principal.FindFirstValue("auth_time").Should().Be(FakeTime.Epoch.ToUnixTimeSeconds().ToString());
        principal.FindFirst("auth_time")!.ValueType.Should().Be(ClaimValueTypes.Integer64);
        principal.FindAll("amr").Select(c => c.Value).Should().Equal("pwd", "otp");
        principal.FindAll("role").Select(c => c.Value).Should().Equal("admin", "editor");
    }

    [Fact]
    public void Identity_uses_cookie_scheme_and_name_role_claim_types()
    {
        var user = Builders.AUser().WithRoles("admin").Build();

        var principal = Factory.Create(user, ["x509"], FakeTime.Epoch, "sid");

        var identity = principal.Identity.Should().BeOfType<ClaimsIdentity>().Subject;
        identity.AuthenticationType.Should().Be(AuthHocSchemes.Cookie);
        identity.IsAuthenticated.Should().BeTrue();
        identity.Name.Should().Be("alice");
        principal.IsInRole("admin").Should().BeTrue();
        principal.IsInRole("editor").Should().BeFalse();
    }

    [Fact]
    public void No_roles_means_no_role_claims()
    {
        var principal = Factory.Create(Builders.AUser().Build(), ["pwd"], FakeTime.Epoch, "sid");

        principal.FindAll("role").Should().BeEmpty();
    }
}
