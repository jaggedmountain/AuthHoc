using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Authentication;

public class CertificateUserResolverTests
{
    private static readonly CertificateIdentity Alice = CertificateIdentity.FromCertificate(TestCertificates.Leaf);

    private static (CertificateUserResolver Resolver, AuthHocDbContext Db) Setup(bool autoRegister, params User[] users) =>
        Setup(autoRegister, [], users);

    private static (CertificateUserResolver Resolver, AuthHocDbContext Db) Setup(bool autoRegister, List<string> emailDomains, params User[] users)
    {
        var db = DbContextFactory.Create();
        db.Users.AddRange(users);
        db.SaveChanges();
        var time = FakeTime.At();
        var usernames = new CertificateUsernames(db);
        var resolver = new CertificateUserResolver(
            db,
            new CertificateOptions { AutoRegister = autoRegister, AutoRegisterEmailDomains = emailDomains },
            new ActiveUserRegistration(db, usernames, time),
            new PendingReviewRegistration(db, usernames, time));
        return (resolver, db);
    }

    [Fact]
    public async Task Matches_by_sha256_thumbprint_first()
    {
        var byThumb = Builders.AUser().WithId("thumb").WithUsername("thumb").WithCertificate(Alice.ThumbprintSha256, "CN=other").Build();
        var bySubject = Builders.AUser().WithId("subj").WithUsername("subj").WithCertificate(null, Alice.Subject).Build();
        var (resolver, _) = Setup(autoRegister: false, byThumb, bySubject);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.User.Id.Should().Be("thumb");
        resolution.Created.Should().BeFalse();
        resolution.Pending.Should().BeFalse();
    }

    [Fact]
    public async Task Matches_a_lower_case_sha1_thumbprint_too()
    {
        var user = Builders.AUser().WithId("thumb").WithCertificate(Alice.ThumbprintSha1!.ToLowerInvariant(), null).Build();
        var (resolver, _) = Setup(autoRegister: false, user);

        (await resolver.ResolveAsync(Alice, CancellationToken.None)).User.Id.Should().Be("thumb");
    }

    [Fact]
    public async Task Matches_by_subject_and_records_the_new_thumbprint()
    {
        var user = Builders.AUser().WithId("subj").WithCertificate("OLDTHUMB", Alice.Subject).Build();
        var (resolver, db) = Setup(autoRegister: false, user);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.User.Id.Should().Be("subj");
        (await db.Users.FindAsync("subj"))!.CertificateThumbprint.Should().Be(Alice.ThumbprintSha256);
    }

    [Fact]
    public async Task Subject_only_identity_matches_by_subject_without_touching_the_thumbprint()
    {
        var user = Builders.AUser().WithId("subj").WithCertificate("KEEP", Alice.Subject).Build();
        var (resolver, db) = Setup(autoRegister: false, user);

        var resolution = await resolver.ResolveAsync(CertificateIdentity.FromSubject("CN=alice,O=Example"), CancellationToken.None);

        resolution.User.Id.Should().Be("subj");
        (await db.Users.FindAsync("subj"))!.CertificateThumbprint.Should().Be("KEEP");
    }

    [Fact]
    public async Task Known_pending_user_is_reported_pending()
    {
        var user = Builders.AUser().WithCertificate(Alice.ThumbprintSha256, null).WithStatus(UserStatus.PendingReview).Build();
        var (resolver, _) = Setup(autoRegister: true, user);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.Pending.Should().BeTrue();
        resolution.Created.Should().BeFalse();
    }

    [Fact]
    public async Task Unknown_certificate_with_auto_register_creates_an_active_user_named_after_the_cn()
    {
        var (resolver, db) = Setup(autoRegister: true);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.Created.Should().BeTrue();
        resolution.Pending.Should().BeFalse();
        var stored = await db.Users.SingleAsync();
        stored.Username.Should().Be("alice");
        stored.Status.Should().Be(UserStatus.Active);
        stored.CertificateThumbprint.Should().Be(Alice.ThumbprintSha256);
        stored.CertificateSubject.Should().Be(Alice.Subject);
        stored.CreatedAt.Should().Be(FakeTime.Epoch);
    }

    [Fact]
    public async Task Unknown_certificate_without_auto_register_creates_a_pending_review_user()
    {
        var (resolver, db) = Setup(autoRegister: false);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.Created.Should().BeTrue();
        resolution.Pending.Should().BeTrue();
        (await db.Users.SingleAsync()).Status.Should().Be(UserStatus.PendingReview);
    }

    [Fact]
    public async Task Taken_username_gets_a_short_suffix()
    {
        var existing = Builders.AUser().WithUsername("alice").Build();
        var (resolver, _) = Setup(autoRegister: true, existing);

        var resolution = await resolver.ResolveAsync(Alice, CancellationToken.None);

        resolution.User.Id.Should().NotBe(existing.Id);
        resolution.User.Username.Should().MatchRegex("^alice-[0-9a-f]{4}$");
    }

    [Fact]
    public async Task Subject_without_cn_uses_the_whole_subject_as_username()
    {
        var (resolver, _) = Setup(autoRegister: true);
        var identity = CertificateIdentity.FromSubject("O=Example, OU=Robots");

        var resolution = await resolver.ResolveAsync(identity, CancellationToken.None);

        resolution.User.Username.Should().Be(identity.Subject);
    }

    private static CertificateIdentity WithEmail(string? email) =>
        new("CN=dana, O=Example", "dana", "SHA1-DANA", "SHA256-DANA", email);

    [Theory]
    [InlineData("dana@example.com")]
    [InlineData("Dana@EXAMPLE.COM")]   // domains compare without case
    public async Task A_listed_email_domain_creates_an_active_user_without_auto_register(string email)
    {
        var (resolver, _) = Setup(autoRegister: false, ["example.com"]);

        var resolution = await resolver.ResolveAsync(WithEmail(email), CancellationToken.None);

        resolution.User.Status.Should().Be(UserStatus.Active);
        resolution.Pending.Should().BeFalse();
    }

    [Theory]
    [InlineData("dana@other.com")]
    [InlineData("dana@mail.example.com")]   // subdomains match only when listed
    [InlineData("example.com")]             // not an address
    [InlineData(null)]
    public async Task Anyone_else_still_queues_for_review(string? email)
    {
        var (resolver, _) = Setup(autoRegister: false, ["example.com"]);

        (await resolver.ResolveAsync(WithEmail(email), CancellationToken.None)).User.Status.Should().Be(UserStatus.PendingReview);
    }

    [Fact]
    public async Task A_leading_at_sign_in_the_list_is_tolerated()
    {
        var (resolver, _) = Setup(autoRegister: false, ["@example.com"]);

        (await resolver.ResolveAsync(WithEmail("dana@example.com"), CancellationToken.None)).User.Status.Should().Be(UserStatus.Active);
    }

    [Fact]
    public async Task Auto_register_still_admits_every_valid_certificate()
    {
        var (resolver, _) = Setup(autoRegister: true, ["example.com"]);

        (await resolver.ResolveAsync(WithEmail("dana@other.com"), CancellationToken.None)).User.Status.Should().Be(UserStatus.Active);
    }
}
