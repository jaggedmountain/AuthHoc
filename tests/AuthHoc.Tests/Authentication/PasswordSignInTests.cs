using AuthHoc.Authentication;
using Microsoft.AspNetCore.Identity;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Authentication;

public class PasswordSignInTests
{
    private static readonly PasswordHasher<User> Hasher = new();

    private static User StoredUser(string password, Action<UserBuilder>? configure = null)
    {
        var builder = Builders.AUser().WithUsername("alice");
        configure?.Invoke(builder);
        var user = builder.Build();
        user.PasswordHash = Hasher.HashPassword(user, password);
        return user;
    }

    private static async Task<(PasswordSignIn SignIn, AuthHoc.Data.AuthHocDbContext Db)> Setup(params User[] users)
    {
        var db = DbContextFactory.Create();
        db.Users.AddRange(users);
        await db.SaveChangesAsync();
        return (new PasswordSignIn(db, Hasher, new AuthenticationOptions(), FakeTime.At()), db);
    }

    [Fact]
    public async Task Correct_password_on_active_user_is_ok()
    {
        var user = StoredUser("correct horse battery");
        var (signIn, _) = await Setup(user);

        var result = await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None);

        result.Status.Should().Be(SignInStatus.Ok);
        result.User.Should().NotBeNull();
        result.User!.Id.Should().Be(user.Id);
    }

    [Theory]
    [InlineData("alice")]
    [InlineData("Alice")]
    [InlineData("ALICE")]
    [InlineData("  alice  ")]
    public async Task Any_spelling_of_the_username_signs_the_same_account_in(string typed)
    {
        // Registration refuses case-variant duplicates, so sign-in has to treat them as one account too —
        // otherwise the uniqueness rule would have no rationale.
        var user = StoredUser("correct horse battery");
        var (signIn, _) = await Setup(user);

        var result = await signIn.VerifyAsync(typed, "correct horse battery", CancellationToken.None);

        result.Status.Should().Be(SignInStatus.Ok);
        result.User!.Id.Should().Be(user.Id);
    }

    [Fact]
    public async Task Wrong_password_is_invalid_credentials_without_user()
    {
        var (signIn, _) = await Setup(StoredUser("correct horse battery"));

        var result = await signIn.VerifyAsync("alice", "wrong", CancellationToken.None);

        result.Should().Be(new SignInResult(null, SignInStatus.InvalidCredentials));
    }

    [Fact]
    public async Task Unknown_user_is_invalid_credentials()
    {
        var (signIn, _) = await Setup();

        var result = await signIn.VerifyAsync("nobody", "whatever", CancellationToken.None);

        result.Should().Be(new SignInResult(null, SignInStatus.InvalidCredentials));
    }

    [Fact]
    public async Task Unknown_user_still_costs_one_hash_comparison()
    {
        var hasher = Substitute.For<IPasswordHasher<User>>();
        hasher.VerifyHashedPassword(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<string>())
            .Returns(PasswordVerificationResult.Failed);
        var signIn = new PasswordSignIn(DbContextFactory.Create(), hasher, new AuthenticationOptions(), FakeTime.At());

        await signIn.VerifyAsync("nobody", "whatever", CancellationToken.None);

        hasher.Received(1).VerifyHashedPassword(Arg.Any<User>(), Arg.Is<string>(h => h.Length > 0), "whatever");
    }

    [Fact]
    public async Task User_without_password_takes_the_dummy_path()
    {
        var hasher = Substitute.For<IPasswordHasher<User>>();
        hasher.VerifyHashedPassword(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<string>())
            .Returns(PasswordVerificationResult.Success);
        var db = DbContextFactory.Create();
        db.Users.Add(Builders.AUser().WithUsername("certonly").Build());
        await db.SaveChangesAsync();
        var signIn = new PasswordSignIn(db, hasher, new AuthenticationOptions(), FakeTime.At());

        var result = await signIn.VerifyAsync("certonly", "anything", CancellationToken.None);

        result.Status.Should().Be(SignInStatus.InvalidCredentials);
        hasher.Received(1).VerifyHashedPassword(Arg.Any<User>(), Arg.Any<string>(), "anything");
    }

    [Theory]
    [InlineData(UserStatus.Disabled, false, SignInStatus.Disabled)]
    [InlineData(UserStatus.PendingReview, false, SignInStatus.PendingReview)]
    [InlineData(UserStatus.PendingReview, true, SignInStatus.PendingReview)]
    [InlineData(UserStatus.Active, true, SignInStatus.TotpRequired)]
    [InlineData(UserStatus.Active, false, SignInStatus.Ok)]
    public async Task Status_maps_from_user_state(UserStatus status, bool totp, SignInStatus expected)
    {
        var user = StoredUser("correct horse battery", b => b.WithStatus(status));
        if (totp)
            user.TotpEnabled = true;
        var (signIn, _) = await Setup(user);

        var result = await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None);

        result.Status.Should().Be(expected);
        result.User.Should().NotBeNull();
    }

    [Fact]
    public async Task Rehash_needed_updates_the_stored_hash()
    {
        var user = StoredUser("correct horse battery");
        var original = user.PasswordHash;
        var hasher = Substitute.For<IPasswordHasher<User>>();
        hasher.VerifyHashedPassword(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<string>())
            .Returns(PasswordVerificationResult.SuccessRehashNeeded);
        hasher.HashPassword(Arg.Any<User>(), Arg.Any<string>()).Returns("new-hash");
        var db = DbContextFactory.Create();
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var result = await new PasswordSignIn(db, hasher, new AuthenticationOptions(), FakeTime.At()).VerifyAsync("alice", "correct horse battery", CancellationToken.None);

        result.Status.Should().Be(SignInStatus.Ok);
        (await db.Users.FindAsync(user.Id))!.PasswordHash.Should().Be("new-hash").And.NotBe(original);
    }

    private static async Task<SignInResult> UnderRequiredTotp(User user)
    {
        var db = DbContextFactory.Create();
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return await new PasswordSignIn(db, Hasher, new AuthenticationOptions { RequireTotp = true }, FakeTime.At())
            .VerifyAsync("alice", "correct horse battery", CancellationToken.None);
    }

    [Fact]
    public async Task Required_totp_sends_a_user_without_one_to_enrol() =>
        (await UnderRequiredTotp(StoredUser("correct horse battery"))).Status.Should().Be(SignInStatus.TotpEnrollmentRequired);

    [Fact]
    public async Task Required_totp_still_asks_an_enrolled_user_for_the_code() =>
        (await UnderRequiredTotp(StoredUser("correct horse battery", b => b.WithTotp("protected")))).Status.Should().Be(SignInStatus.TotpRequired);

    [Theory]
    [InlineData(UserStatus.Disabled, SignInStatus.Disabled)]
    [InlineData(UserStatus.PendingReview, SignInStatus.PendingReview)]
    public async Task Account_status_outranks_the_totp_requirement(UserStatus status, SignInStatus expected) =>
        (await UnderRequiredTotp(StoredUser("correct horse battery", b => b.WithStatus(status)))).Status.Should().Be(expected);

    private static async Task<(PasswordSignIn SignIn, AuthHoc.Data.AuthHocDbContext Db, Microsoft.Extensions.Time.Testing.FakeTimeProvider Time)>
        SetupWithLockout(User user, bool requireTotp = false)
    {
        var db = DbContextFactory.Create();
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var time = FakeTime.At();
        var options = new AuthenticationOptions { RequireTotp = requireTotp, Lockout = { MaxFailedAttempts = 3, DurationMinutes = 15 } };
        return (new PasswordSignIn(db, Hasher, options, time), db, time);
    }

    [Fact]
    public async Task Repeated_failures_lock_the_account_and_hide_it_behind_the_generic_failure()
    {
        var user = StoredUser("correct horse battery");
        var (signIn, _, time) = await SetupWithLockout(user);

        for (var i = 0; i < 3; i++)
            (await signIn.VerifyAsync("alice", "wrong", CancellationToken.None)).Status.Should().Be(SignInStatus.InvalidCredentials);

        user.LockoutEndsAt.Should().Be(time.GetUtcNow().AddMinutes(15));
        var locked = await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None);
        locked.Status.Should().Be(SignInStatus.InvalidCredentials, "a locked account answers like a wrong password");
        locked.User.Should().BeNull();

        time.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromSeconds(1));
        (await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None)).Status.Should().Be(SignInStatus.Ok);
        user.LockoutEndsAt.Should().BeNull();
        user.FailedSignInCount.Should().Be(0);
    }

    [Fact]
    public async Task A_completed_sign_in_clears_the_failure_count()
    {
        var user = StoredUser("correct horse battery");
        var (signIn, _, _) = await SetupWithLockout(user);

        await signIn.VerifyAsync("alice", "wrong", CancellationToken.None);
        await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None);

        user.FailedSignInCount.Should().Be(0);
    }

    [Fact]
    public async Task Passing_only_the_password_step_does_not_clear_the_failure_count()
    {
        // Otherwise someone holding the password could reset the count between rounds of TOTP guesses.
        var user = StoredUser("correct horse battery");
        user.TotpEnabled = true;
        user.FailedSignInCount = 2;
        var (signIn, _, _) = await SetupWithLockout(user);

        (await signIn.VerifyAsync("alice", "correct horse battery", CancellationToken.None)).Status.Should().Be(SignInStatus.TotpRequired);

        user.FailedSignInCount.Should().Be(2);
    }
}
