using AuthHoc.Oidc.Grants;

namespace AuthHoc.Tests.Oidc.Grants;

public class ScopeResolverTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly ScopeResolver _resolver;

    public ScopeResolverTests()
    {
        _h.AddResource(Builders.AResource().WithScope("api.write", "role department").Build());
        _h.AddResource(Builders.AResource().WithId("billing").WithoutScopes().WithScope("billing.read", "account").Build());
        _resolver = new ScopeResolver(_h.Db);
    }

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task Audiences_are_resources_with_an_intersecting_scope()
    {
        var r = await _resolver.ResolveAsync("openid api.read", default);

        r.Audiences.Should().Equal("api");
    }

    [Fact]
    public async Task Claim_types_union_resource_scopes_and_standard_scopes()
    {
        var r = await _resolver.ResolveAsync("openid profile email api.write billing.read", default);

        r.Audiences.Should().Equal("api", "billing");
        r.ClaimTypes.Should().BeEquivalentTo(
            "role", "department", "account",
            // all fourteen profile claims (OIDC Core §5.4)
            "name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile",
            "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
            "email", "email_verified");
    }

    [Fact]
    public async Task Openid_alone_releases_nothing()
    {
        var r = await _resolver.ResolveAsync("openid", default);

        r.Audiences.Should().BeEmpty();
        r.ClaimTypes.Should().BeEmpty();
    }

    [Fact]
    public async Task Empty_scope_resolves_to_nothing()
    {
        var r = await _resolver.ResolveAsync("", default);

        r.Audiences.Should().BeEmpty();
        r.ClaimTypes.Should().BeEmpty();
    }

    [Fact]
    public void Standard_claim_types_are_only_profile_and_email() =>
        ScopeResolver.StandardClaimTypesFor("email offline_access").Should().Equal("email", "email_verified");
}
