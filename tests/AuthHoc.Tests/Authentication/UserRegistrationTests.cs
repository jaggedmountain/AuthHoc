using System.Globalization;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Authentication;

/// <summary>
/// The registration decision: a valid invitation is pre-approval and skips the queue; everything else queues.
/// </summary>
public class UserRegistrationTests : IDisposable
{
    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly RegistrationOptions _registration = new();
    private readonly InvitationOptions _invitations = new();

    public void Dispose() => _db.Dispose();

    private InvitationService Invitations() => new(_db, _time);

    private UserRegistration Registration() => new(
        _db, Invitations(), new PasswordHasher<User>(), NSubstitute.Substitute.For<IPasskeyService>(), _registration, _invitations, _time);

    /// <summary>Issues an invitation and returns its token.</summary>
    private string Invite(int uses = 1, DateTimeOffset? expiresAt = null, string? label = null)
    {
        var issued = Invitations().Issue(uses, expiresAt, label, createdByUserId: "admin");
        _db.SaveChanges();
        return issued.Token;
    }

    private Task<RegistrationResult> RegisterAsync(string username = "newcomer", string password = "correct horse battery", string? token = null) =>
        Registration().RegisterAsync(username, password, token, default);

    [Fact]
    public async Task Registering_without_an_invitation_joins_the_review_queue()
    {
        var result = await RegisterAsync();

        result.Succeeded.Should().BeTrue();
        result.User!.Status.Should().Be(UserStatus.PendingReview);
        result.User.InvitationId.Should().BeNull();
        result.User.PasswordHash.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task A_valid_invitation_skips_the_queue_and_records_which_one_let_them_in()
    {
        var token = Invite();

        var result = await RegisterAsync(token: token);

        result.User!.Status.Should().Be(UserStatus.Active);
        result.User.InvitationId.Should().Be(_db.Invitations.Single().Id);
    }

    [Fact]
    public async Task Turning_off_invitation_auto_register_queues_invited_registrations_too()
    {
        // The same switch Certificate:AutoRegister is for a valid client certificate.
        _invitations.AutoRegister = false;
        var token = Invite();

        var result = await RegisterAsync(token: token);

        result.User!.Status.Should().Be(UserStatus.PendingReview);
        // The use is still spent: the invitation was valid and has been redeemed.
        _db.Invitations.Single().UsesRemaining.Should().Be(0);
    }

    [Fact]
    public async Task A_single_use_invitation_works_once()
    {
        var token = Invite(uses: 1);

        (await RegisterAsync("first", token: token)).User!.Status.Should().Be(UserStatus.Active);

        var second = await RegisterAsync("second", token: token);
        second.Succeeded.Should().BeFalse();
        second.Failure.Should().Be(RegistrationFailure.InvitationInvalid);
        second.Rejection.Should().Be(InvitationRejection.Exhausted);
    }

    [Fact]
    public async Task A_multi_use_invitation_decrements_until_it_is_spent()
    {
        var token = Invite(uses: 3);

        for (var i = 0; i < 3; i++)
            (await RegisterAsync($"user{i}", token: token)).User!.Status.Should().Be(UserStatus.Active);

        var invitation = _db.Invitations.Single();
        invitation.UsesRemaining.Should().Be(0);
        invitation.UsesTotal.Should().Be(3);

        var fourth = await RegisterAsync("user3", token: token);
        fourth.Rejection.Should().Be(InvitationRejection.Exhausted);
    }

    [Fact]
    public async Task An_expired_invitation_is_refused()
    {
        var token = Invite(expiresAt: _time.GetUtcNow().AddMinutes(30));
        _time.Advance(TimeSpan.FromMinutes(31));

        var result = await RegisterAsync(token: token);

        result.Failure.Should().Be(RegistrationFailure.InvitationInvalid);
        result.Rejection.Should().Be(InvitationRejection.Expired);
        _db.Users.Should().BeEmpty();
    }

    [Fact]
    public async Task An_invitation_with_no_expiry_keeps_working()
    {
        var token = Invite(uses: 2, expiresAt: null);
        _time.Advance(TimeSpan.FromDays(365));

        (await RegisterAsync(token: token)).User!.Status.Should().Be(UserStatus.Active);
    }

    [Fact]
    public async Task A_revoked_invitation_is_refused()
    {
        var token = Invite(uses: 5);
        _db.Invitations.Single().RevokedAt = _time.GetUtcNow();
        _db.SaveChanges();

        var result = await RegisterAsync(token: token);

        result.Rejection.Should().Be(InvitationRejection.Revoked);
    }

    [Fact]
    public async Task An_unknown_token_is_refused_without_creating_anything()
    {
        var result = await RegisterAsync(token: "not-a-real-invitation-token");

        result.Failure.Should().Be(RegistrationFailure.InvitationInvalid);
        result.Rejection.Should().Be(InvitationRejection.Unknown);
        _db.Users.Should().BeEmpty();
    }

    [Fact]
    public async Task A_refused_registration_does_not_spend_a_use()
    {
        var token = Invite(uses: 2);
        await RegisterAsync("taken", token: token);

        // Same username again: the account is refused, so the second use must survive.
        var clash = await RegisterAsync("taken", token: token);

        clash.Failure.Should().Be(RegistrationFailure.UsernameTaken);
        _db.Invitations.Single().UsesRemaining.Should().Be(1);
    }

    [Fact]
    public async Task Usernames_are_taken_case_insensitively()
    {
        await RegisterAsync("Alice");

        var clash = await RegisterAsync("alice");

        clash.Failure.Should().Be(RegistrationFailure.UsernameTaken);
    }

    [Fact]
    public async Task Case_folding_does_not_depend_on_the_server_locale()
    {
        // Turkish lowercases "I" to dotless "ı", so a culture-sensitive fold would let "IAIN" past an
        // existing "iain" and create two accounts differing only by case. Only reachable now that ICU is
        // on — invariant mode made every locale behave the same and hid it.
        using var _ = new CultureScope("tr-TR");
        await RegisterAsync("iain");

        var clash = await RegisterAsync("IAIN");

        clash.Failure.Should().Be(RegistrationFailure.UsernameTaken);
        _db.Users.Count(u => u.Username == "IAIN").Should().Be(0);
    }


    [Fact]
    public async Task Registration_can_be_switched_off_entirely()
    {
        _registration.Enabled = false;

        (await RegisterAsync()).Failure.Should().Be(RegistrationFailure.Disabled);
        _db.Users.Should().BeEmpty();
    }

    [Fact]
    public async Task An_invitation_only_server_refuses_uninvited_registrations()
    {
        _registration.RequireInvitation = true;

        (await RegisterAsync()).Failure.Should().Be(RegistrationFailure.InvitationRequired);
        (await RegisterAsync(token: Invite())).User!.Status.Should().Be(UserStatus.Active);
    }

    [Fact]
    public void Only_the_hash_of_a_token_is_stored()
    {
        var issued = Invitations().Issue(1, null, "for Bob", "admin");
        _db.SaveChanges();

        issued.Invitation.TokenHash.Should().Be(issued.Token.Sha256Hex()).And.NotBe(issued.Token);
        _db.Invitations.Single().Label.Should().Be("for Bob");
        issued.Token.Length.Should().Be(43); // 32 bytes, base64url, unpadded
    }

    [Fact]
    public void Issuing_an_invitation_with_no_uses_is_rejected()
    {
        var act = () => Invitations().Issue(0, null, null, "admin");

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task Whitespace_around_a_pasted_token_is_tolerated()
    {
        var token = Invite();

        (await RegisterAsync(token: $"  {token}\n")).User!.Status.Should().Be(UserStatus.Active);
    }

    [Fact]
    public void Uniqueness_is_enforced_by_the_database_not_just_the_pre_insert_check()
    {
        // The check before the insert is a read-then-write race; the unique index is what actually makes two
        // accounts differing only by case impossible. Asserted on the model because the in-memory provider
        // does not enforce unique indexes — the real thing is exercised against postgres.
        var user = _db.Model.FindEntityType(typeof(User))!;

        var normalized = user.GetIndexes()
            .Single(i => i.Properties.Select(p => p.Name).SequenceEqual(new[] { nameof(User.NormalizedUsername) }));
        normalized.IsUnique.Should().BeTrue();

        var plain = user.GetIndexes()
            .Single(i => i.Properties.Select(p => p.Name).SequenceEqual(new[] { nameof(User.Username) }));
        plain.IsUnique.Should().BeFalse("case-sensitive uniqueness on the typed form would defeat the point");
    }

    [Fact]
    public async Task Normalization_follows_the_username()
    {
        var result = await RegisterAsync("MixedCase");

        result.User!.Username.Should().Be("MixedCase", "the typed form is what gets shown back");
        result.User.NormalizedUsername.Should().Be("MIXEDCASE");
    }

    /// <summary>Runs a block under a given culture and puts the old one back, whatever happens.</summary>
    private sealed class CultureScope : IDisposable
    {
        private readonly CultureInfo _previous = CultureInfo.CurrentCulture;

        public CultureScope(string name) => CultureInfo.CurrentCulture = new CultureInfo(name);

        public void Dispose() => CultureInfo.CurrentCulture = _previous;
    }
}
