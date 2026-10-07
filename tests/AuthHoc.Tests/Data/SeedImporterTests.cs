using AuthHoc.Security;
using AuthHoc.Data;
using AuthHoc.Data.Seeding;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Data;

public class SeedImporterTests
{
    private readonly string _dbName = Guid.NewGuid().ToString("n");
    private readonly PasswordHasher<User> _hasher = new();
    private readonly DataAtRestEncryptor _dataProtection = TestKeys.Encryptor();
    private readonly FakeTimeProvider _time = FakeTime.At();

    private AuthHocDbContext Db() => DbContextFactory.Create(_dbName);

    private SeedImporter Importer(AuthHocDbContext db) =>
        new(db, _hasher, _dataProtection, _time, NullLogger<SeedImporter>.Instance);

    private async Task<SeedImportResult> Import(SeedModel seed)
    {
        using var db = Db();
        return await Importer(db).ImportAsync(seed, CancellationToken.None);
    }

    private static SeedModel FullSeed() => new()
    {
        Users =
        [
            new SeedUser { Username = "admin", Password = "admin-pw-123456", Roles = "admin" },
            new SeedUser { Id = "u-alice", Username = "alice", Password = "alice-pw-123456", Totp = "JBSWY3DPEHPK3PXP" },
            new SeedUser { Username = "cert-bob", CertificateThumbprint = "AB12", CertificateSubject = "CN=bob", Status = UserStatus.PendingReview },
        ],
        Clients =
        [
            new SeedClient
            {
                Id = "spa",
                Name = "SPA",
                RedirectUris = ["http://localhost:3000/cb"],
                PostLogoutRedirectUris = ["http://localhost:3000/"],
                AllowedGrants = "authorization_code refresh_token",
                AllowedScopes = "openid profile offline_access api.read",
            },
            new SeedClient
            {
                Id = "svc",
                Name = "Service",
                Secrets = ["svc-secret-0123456789-abcdefghijklmn", "{hash}" + "other".Sha256Hex()],
                AllowedGrants = "client_credentials",
                AllowedScopes = "api.read api.write",
                SkipConsent = true,
                Durations = new ClientDurations { AccessToken = "2h" },
            },
        ],
        Resources =
        [
            new Resource
            {
                Id = "api",
                Name = "API",
                Scopes =
                [
                    new Scope { Name = "api.read", Description = "Read", ClaimTypes = "role" },
                    new Scope { Name = "api.write", ClaimTypes = "role" },
                ],
            },
        ],
        Claims =
        [
            new SeedClaim { Username = "alice", Type = "name", Value = "Alice Example" },
            new SeedClaim { Username = "alice", Type = "email", Value = "alice@example.test" },
            new SeedClaim { Username = "alice", ClientId = "svc", Type = "role", Value = "reader" },
            new SeedClaim { Username = "admin", Type = "role", Value = "admin" },
        ],
    };

    [Fact]
    public async Task Imports_users_clients_resources_and_claims()
    {
        var result = await Import(FullSeed());

        result.Should().Be(new SeedImportResult(Added: 3 + 2 + 1 + 4, Modified: 0));

        using var db = Db();
        var users = await db.Users.OrderBy(u => u.Username).ToListAsync();
        users.Select(u => u.Username).Should().Equal("admin", "alice", "cert-bob");
        users.Should().AllSatisfy(u => u.CreatedAt.Should().Be(FakeTime.Epoch));

        var alice = users.Single(u => u.Username == "alice");
        alice.Id.Should().Be("u-alice");
        alice.PasswordHash.Should().NotBeNull().And.NotContain("alice-pw");
        _hasher.VerifyHashedPassword(alice, alice.PasswordHash!, "alice-pw-123456").Should().Be(PasswordVerificationResult.Success);
        alice.TotpEnabled.Should().BeTrue();
        alice.TotpSecretProtected.Should().NotBe("JBSWY3DPEHPK3PXP");
        _dataProtection.UnprotectString(alice.TotpSecretProtected!, SeedImporter.TotpProtectorPurpose).Should().Be("JBSWY3DPEHPK3PXP");

        var admin = users.Single(u => u.Username == "admin");
        admin.Id.Should().HaveLength(32);
        admin.Roles.Should().Be("admin");
        admin.TotpEnabled.Should().BeFalse();

        var bob = users.Single(u => u.Username == "cert-bob");
        bob.PasswordHash.Should().BeNull();
        bob.Status.Should().Be(UserStatus.PendingReview);
        bob.CertificateThumbprint.Should().Be("AB12");
        bob.CertificateSubject.Should().Be("CN=bob");

        var clients = await db.Clients.OrderBy(c => c.Id).ToListAsync();
        clients.Select(c => c.Id).Should().Equal("spa", "svc");
        var spa = clients[0];
        spa.IsPublic.Should().BeTrue();
        spa.RedirectUris.Should().Equal("http://localhost:3000/cb");
        spa.PostLogoutRedirectUris.Should().Equal("http://localhost:3000/");
        spa.Durations.AccessToken.Should().Be("1h");
        var svc = clients[1];
        svc.Secrets.Select(s => s.Value).Should().Equal("svc-secret-0123456789-abcdefghijklmn".Sha256Hex(), "other".Sha256Hex());
        svc.Secrets.Should().AllSatisfy(s => s.Kind.Should().Be(SecretKind.Sha256));
        svc.SkipConsent.Should().BeTrue();
        svc.Durations.AccessToken.Should().Be("2h");
        svc.Durations.Code.Should().Be("5m");

        var api = await db.Resources.SingleAsync();
        api.Name.Should().Be("API");
        api.Scopes.Select(s => (s.Name, s.Description, s.ClaimTypes))
            .Should().Equal(("api.read", "Read", "role"), ("api.write", null, "role"));

        var claims = await db.UserClaims.ToListAsync();
        claims.Should().HaveCount(4);
        claims.Where(c => c.UserId == "u-alice").Select(c => (c.ClientId, c.Type, c.Value)).Should().BeEquivalentTo(
        [
            (Constants.AuthHocClientId, "name", "Alice Example"),
            (Constants.AuthHocClientId, "email", "alice@example.test"),
            ("svc", "role", "reader"),
        ]);
        claims.Single(c => c.UserId == admin.Id).Should().BeEquivalentTo(new { ClientId = Constants.AuthHocClientId, Type = "role", Value = "admin" });
        claims.Should().AllSatisfy(c => c.CreatedAt.Should().Be(FakeTime.Epoch));
    }

    [Fact]
    public async Task Reimporting_the_same_seed_changes_nothing()
    {
        await Import(FullSeed());
        string Snapshot(AuthHocDbContext db) => string.Join('\n',
            db.Users.AsNoTracking().OrderBy(u => u.Id).AsEnumerable().Select(u => $"{u.Id}|{u.Username}|{u.PasswordHash}|{u.TotpSecretProtected}|{u.TotpEnabled}|{u.Roles}|{u.Status}|{u.CreatedAt}")
            .Concat(db.Clients.AsNoTracking().OrderBy(c => c.Id).AsEnumerable().Select(c => $"{c.Id}|{c.Name}|{string.Join(',', c.Secrets.Select(s => s.Value))}|{string.Join(',', c.RedirectUris)}|{c.Durations.AccessToken}"))
            .Concat(db.Resources.AsNoTracking().OrderBy(r => r.Id).AsEnumerable().Select(r => $"{r.Id}|{string.Join(',', r.Scopes.Select(s => s.Name))}"))
            .Concat(db.UserClaims.AsNoTracking().OrderBy(c => c.Id).AsEnumerable().Select(c => $"{c.Id}|{c.UserId}|{c.ClientId}|{c.Type}|{c.Value}")));
        string before;
        using (var db = Db()) before = Snapshot(db);

        _time.Advance(TimeSpan.FromDays(1));
        var second = await Import(FullSeed());

        second.Should().Be(SeedImportResult.Empty);
        using var after = Db();
        Snapshot(after).Should().Be(before);
        after.Users.Count().Should().Be(3);
        after.Clients.Count().Should().Be(2);
        after.Resources.Count().Should().Be(1);
        after.UserClaims.Count().Should().Be(4);
    }

    [Fact]
    public async Task Hash_prefixed_password_is_stored_verbatim_without_prefix()
    {
        var precomputed = _hasher.HashPassword(new User { Username = "x" }, "known-password-1234");

        await Import(new SeedModel { Users = [new SeedUser { Username = "pre", Password = "{hash}" + precomputed }] });

        using var db = Db();
        var user = await db.Users.SingleAsync();
        user.PasswordHash.Should().Be(precomputed);
        _hasher.VerifyHashedPassword(user, user.PasswordHash!, "known-password-1234").Should().Be(PasswordVerificationResult.Success);
    }

    [Fact]
    public async Task Hash_prefixed_totp_secret_is_stored_verbatim_without_prefix()
    {
        await Import(new SeedModel { Users = [new SeedUser { Username = "pre", Totp = "{hash}already-protected" }] });

        using var db = Db();
        var user = await db.Users.SingleAsync();
        user.TotpSecretProtected.Should().Be("already-protected");
        user.TotpEnabled.Should().BeTrue();
    }

    [Fact]
    public async Task Changed_password_is_rehashed_and_counted_as_modified()
    {
        await Import(new SeedModel { Users = [new SeedUser { Username = "alice", Password = "first-password-1" }] });

        var result = await Import(new SeedModel { Users = [new SeedUser { Username = "alice", Password = "second-password-2" }] });

        result.Should().Be(new SeedImportResult(0, 1));
        using var db = Db();
        var user = await db.Users.SingleAsync();
        _hasher.VerifyHashedPassword(user, user.PasswordHash!, "second-password-2").Should().Be(PasswordVerificationResult.Success);
    }

    [Fact]
    public async Task Omitted_password_and_totp_leave_existing_credentials_untouched()
    {
        await Import(new SeedModel { Users = [new SeedUser { Username = "alice", Password = "first-password-1", Totp = "SECRET", Roles = "a" }] });
        string? hash, totp;
        using (var db = Db())
        {
            var u = await db.Users.SingleAsync();
            (hash, totp) = (u.PasswordHash, u.TotpSecretProtected);
        }

        var result = await Import(new SeedModel { Users = [new SeedUser { Username = "alice", Roles = "a b" }] });

        result.Should().Be(new SeedImportResult(0, 1));
        using var after = Db();
        var user = await after.Users.SingleAsync();
        user.Roles.Should().Be("a b");
        user.PasswordHash.Should().Be(hash);
        user.TotpSecretProtected.Should().Be(totp);
        user.TotpEnabled.Should().BeTrue();
    }

    [Fact]
    public async Task Existing_user_matched_by_username_keeps_its_id_and_created_at()
    {
        using (var db = Db())
        {
            db.Users.Add(Builders.AUser().WithId("orig").WithUsername("alice").Build());
            await db.SaveChangesAsync();
        }
        _time.Advance(TimeSpan.FromDays(3));

        await Import(new SeedModel { Users = [new SeedUser { Username = "alice", Roles = "admin" }] });

        using var after = Db();
        var user = await after.Users.SingleAsync();
        user.Id.Should().Be("orig");
        user.CreatedAt.Should().Be(FakeTime.Epoch);
        user.Roles.Should().Be("admin");
    }

    [Fact]
    public async Task Existing_user_matched_by_id_can_be_renamed()
    {
        await Import(new SeedModel { Users = [new SeedUser { Id = "u1", Username = "old" }] });

        await Import(new SeedModel { Users = [new SeedUser { Id = "u1", Username = "new" }] });

        using var db = Db();
        (await db.Users.SingleAsync()).Username.Should().Be("new");
    }

    [Fact]
    public async Task Renaming_onto_an_existing_username_throws()
    {
        await Import(new SeedModel { Users = [new SeedUser { Id = "u1", Username = "one" }, new SeedUser { Id = "u2", Username = "two" }] });

        var act = () => Import(new SeedModel { Users = [new SeedUser { Id = "u1", Username = "two" }] });

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*belongs to another user*");
    }

    [Fact]
    public async Task Later_entry_for_the_same_key_wins_within_one_import()
    {
        var result = await Import(new SeedModel
        {
            Users = [new SeedUser { Username = "alice", Roles = "a" }, new SeedUser { Username = "alice", Roles = "b" }],
            Clients = [new SeedClient { Id = "c", Name = "first" }, new SeedClient { Id = "c", Name = "second" }],
            Resources = [new Resource { Id = "r", Name = "first" }, new Resource { Id = "r", Name = "second" }],
            Claims = [new SeedClaim { Username = "alice", Type = "t", Value = "v" }, new SeedClaim { Username = "alice", Type = "t", Value = "v" }],
        });

        result.Should().Be(new SeedImportResult(Added: 4, Modified: 0));
        using var db = Db();
        (await db.Users.SingleAsync()).Roles.Should().Be("b");
        (await db.Clients.SingleAsync()).Name.Should().Be("second");
        (await db.Resources.SingleAsync()).Name.Should().Be("second");
        (await db.UserClaims.CountAsync()).Should().Be(1);
    }

    [Fact]
    public async Task Client_reimport_overwrites_fields_and_rehashing_is_stable()
    {
        await Import(new SeedModel { Clients = [new SeedClient { Id = "c", Secrets = ["svc-secret-0123456789-abcdefghijklmn"], RedirectUris = ["https://a/cb"] }] });

        var result = await Import(new SeedModel { Clients = [new SeedClient { Id = "c", Secrets = ["svc-secret-0123456789-abcdefghijklmn", "second-secret-0123456789-abcdefghij"], RedirectUris = ["https://b/cb"], Enabled = false }] });

        result.Should().Be(new SeedImportResult(0, 1));
        using var db = Db();
        var client = await db.Clients.SingleAsync();
        client.Secrets.Select(s => s.Value).Should().Equal("svc-secret-0123456789-abcdefghijklmn".Sha256Hex(), "second-secret-0123456789-abcdefghij".Sha256Hex());
        client.RedirectUris.Should().Equal("https://b/cb");
        client.Enabled.Should().BeFalse();
    }

    [Fact]
    public async Task Claims_resolve_username_to_existing_database_user()
    {
        using (var db = Db())
        {
            db.Users.Add(Builders.AUser().WithId("db-user").WithUsername("bob").Build());
            db.UserClaims.Add(new UserClaim { UserId = "db-user", ClientId = Constants.AuthHocClientId, Type = "name", Value = "Bob" });
            await db.SaveChangesAsync();
        }

        var result = await Import(new SeedModel
        {
            Claims =
            [
                new SeedClaim { Username = "bob", Type = "name", Value = "Bob" },
                new SeedClaim { Username = "bob", Type = "email", Value = "bob@example.test" },
            ],
        });

        result.Should().Be(new SeedImportResult(1, 0));
        using var after = Db();
        var claims = await after.UserClaims.Where(c => c.UserId == "db-user").ToListAsync();
        claims.Select(c => c.Type).Should().BeEquivalentTo("name", "email");
    }

    [Fact]
    public async Task Claim_for_unknown_user_throws()
    {
        var act = () => Import(new SeedModel { Claims = [new SeedClaim { Username = "ghost", Type = "t", Value = "v" }] });

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*unknown user 'ghost'*");
        using var db = Db();
        (await db.UserClaims.CountAsync()).Should().Be(0);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    public async Task Client_without_id_throws(string id)
    {
        var act = () => Import(new SeedModel { Clients = [new SeedClient { Id = id }] });

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*client without an Id*");
    }

    [Fact]
    public async Task Empty_client_secret_throws()
    {
        var act = () => Import(new SeedModel { Clients = [new SeedClient { Id = "c", Secrets = [""] }] });

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*exactly one of Value, Hash, FromFile or FromEnv*");
    }

    [Fact]
    public async Task Empty_seed_is_a_noop()
    {
        var result = await Import(new SeedModel());

        result.Should().Be(SeedImportResult.Empty);
    }

    private const string Owned = "owned-secret-0123456789-abcdefghijklm";

    [Fact]
    public async Task Seeded_resources_are_owned_by_the_seed()
    {
        await Import(new SeedModel { Resources = [new Resource { Id = "api" }] });

        using var db = Db();
        (await db.Resources.SingleAsync(r => r.Id == "api")).SeedManaged.Should().BeTrue();
    }

    [Fact]
    public async Task A_resource_the_seed_stops_declaring_is_handed_to_the_admin_api()
    {
        await Import(new SeedModel { Resources = [new Resource { Id = "api" }, new Resource { Id = "billing" }] });

        await Import(new SeedModel { Resources = [new Resource { Id = "api" }] });

        using var db = Db();
        (await db.Resources.SingleAsync(r => r.Id == "api")).SeedManaged.Should().BeTrue();
        (await db.Resources.SingleAsync(r => r.Id == "billing")).SeedManaged.Should().BeFalse("the seed no longer declares it");
    }

    [Fact]
    public async Task Resources_created_through_the_admin_api_are_never_claimed()
    {
        using (var db = Db())
        {
            db.Resources.Add(Builders.AResource().WithId("hand-made").Build());
            await db.SaveChangesAsync();
        }

        await Import(new SeedModel { Resources = [new Resource { Id = "api" }] });

        using var check = Db();
        (await check.Resources.SingleAsync(r => r.Id == "hand-made")).SeedManaged.Should().BeFalse();
    }

    [Fact]
    public async Task Seeded_clients_are_owned_by_the_seed()
    {
        await Import(new SeedModel { Clients = [new SeedClient { Id = "owned", Secrets = [Owned] }] });

        using var db = Db();
        (await db.Clients.SingleAsync(c => c.Id == "owned")).SeedManaged.Should().BeTrue();
    }

    [Fact]
    public async Task A_client_the_seed_stops_declaring_is_handed_to_the_admin_api()
    {
        await Import(new SeedModel { Clients = [new SeedClient { Id = "a" }, new SeedClient { Id = "b" }] });

        await Import(new SeedModel { Clients = [new SeedClient { Id = "a" }] });

        using var db = Db();
        (await db.Clients.SingleAsync(c => c.Id == "a")).SeedManaged.Should().BeTrue();
        (await db.Clients.SingleAsync(c => c.Id == "b")).SeedManaged.Should().BeFalse("the seed no longer declares it");
    }

    [Fact]
    public async Task Clients_created_through_the_admin_api_are_never_claimed()
    {
        using (var db = Db())
        {
            db.Clients.Add(Builders.AClient().WithId("hand-made").Build());
            await db.SaveChangesAsync();
        }

        await Import(new SeedModel { Clients = [new SeedClient { Id = "owned", Secrets = [Owned] }] });

        using var check = Db();
        (await check.Clients.SingleAsync(c => c.Id == "hand-made")).SeedManaged.Should().BeFalse();
    }

    [Fact]
    public async Task Seeded_secret_expiry_and_description_reach_the_client()
    {
        var expires = new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

        await Import(new SeedModel
        {
            Clients = [new SeedClient { Id = "rotating", Secrets = [Owned, new SeedSecret { Hash = Owned.Sha256Hex(), Description = "old", ExpiresAt = expires }] }],
        });

        using var db = Db();
        var secrets = (await db.Clients.SingleAsync(c => c.Id == "rotating")).Secrets;
        secrets.Should().HaveCount(2);
        secrets[1].Should().BeEquivalentTo(new { Description = "old", ExpiresAt = (DateTimeOffset?)expires });
    }
}
