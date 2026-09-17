using AuthHoc.Oidc.Grants;

namespace AuthHoc.Tests.Oidc.Grants;

public class ConsentStoreTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly ConsentStore _store;

    public ConsentStoreTests()
    {
        _h.AddClient(Builders.AClient().WithId("spa").Build());
        _h.AddClient(Builders.AClient().WithId("forever").WithDurations(d => d.Consent = "0").Build());
        _store = new ConsentStore(_h.Db, _h.Grants, _h.Time);
    }

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task No_consent_means_no_valid_consent() =>
        (await _store.HasValidConsentAsync("alice", "spa", "openid", default)).Should().BeFalse();

    [Fact]
    public async Task Granted_scope_covers_subsets_but_not_supersets()
    {
        await _store.GrantConsentAsync("alice", "spa", "openid profile", default);

        (await _store.HasValidConsentAsync("alice", "spa", "openid", default)).Should().BeTrue();
        (await _store.HasValidConsentAsync("alice", "spa", "profile openid", default)).Should().BeTrue();
        (await _store.HasValidConsentAsync("alice", "spa", "openid email", default)).Should().BeFalse();
        (await _store.HasValidConsentAsync("bob", "spa", "openid", default)).Should().BeFalse();
        (await _store.HasValidConsentAsync("alice", "other", "openid", default)).Should().BeFalse();
    }

    [Fact]
    public async Task Granting_again_merges_scopes_and_keeps_a_single_live_record()
    {
        await _store.GrantConsentAsync("alice", "spa", "openid", default);
        await _store.GrantConsentAsync("alice", "spa", "email", default);

        (await _store.HasValidConsentAsync("alice", "spa", "openid email", default)).Should().BeTrue();
        _h.Db.Grants.Count(g => g.Kind == GrantKind.Consent && g.RevokedAt == null).Should().Be(1);
        _h.Db.Grants.Single(g => g.Kind == GrantKind.Consent && g.RevokedAt == null).Scope.Should().Be("openid email");
    }

    [Fact]
    public async Task Consent_expires_after_the_client_duration()
    {
        await _store.GrantConsentAsync("alice", "spa", "openid", default);
        var grant = _h.Db.Grants.Single(g => g.Kind == GrantKind.Consent);
        grant.ExpiresAt.Should().Be(_h.Now + TimeSpan.FromDays(30));

        _h.Time.Advance(TimeSpan.FromDays(30));

        (await _store.HasValidConsentAsync("alice", "spa", "openid", default)).Should().BeFalse();
    }

    [Fact]
    public async Task Zero_duration_never_expires()
    {
        await _store.GrantConsentAsync("alice", "forever", "openid", default);
        _h.Time.Advance(TimeSpan.FromDays(3650));

        (await _store.HasValidConsentAsync("alice", "forever", "openid", default)).Should().BeTrue();
    }

    [Fact]
    public async Task Expired_consent_is_not_merged_into_a_new_grant()
    {
        await _store.GrantConsentAsync("alice", "spa", "openid", default);
        _h.Time.Advance(TimeSpan.FromDays(31));

        await _store.GrantConsentAsync("alice", "spa", "email", default);

        (await _store.HasValidConsentAsync("alice", "spa", "openid", default)).Should().BeFalse();
        (await _store.HasValidConsentAsync("alice", "spa", "email", default)).Should().BeTrue();
    }
}
