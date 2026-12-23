using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Data;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;

namespace AuthHoc.Tests.Authentication;

/// <summary>
/// Both ceremonies end to end against a <see cref="VirtualAuthenticator"/>: real keys, real signatures, real
/// byte layouts. Everything a hostile client could tamper with gets its own failing case.
/// </summary>
public class PasskeyServiceTests : IDisposable
{
    private const string RpId = "auth.example";
    private const string Origin = "https://auth.example";

    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly PasskeyOptions _options = new() { RelyingPartyId = RpId, Origins = [Origin] };
    private readonly User _alice;

    public PasskeyServiceTests()
    {
        _alice = Builders.AUser().WithId("alice").WithUsername("alice").Build();
        _db.Users.Add(_alice);
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    private PasskeyService Service()
    {
        var accessor = Substitute.For<IHttpContextAccessor>();
        var ctx = new DefaultHttpContext();
        ctx.Request.Scheme = "https";
        ctx.Request.Host = new HostString(RpId);
        accessor.HttpContext.Returns(ctx);
        return new PasskeyService(_db, _options, accessor, _time);
    }

    /// <summary>Runs a full registration and returns the challenge it was bound to.</summary>
    private async Task<PasskeyCredential> RegisterAsync(VirtualAuthenticator authenticator, string? label = null)
    {
        var ceremony = await Service().BeginRegistrationAsync(_alice, default);
        var registration = await Service().CompleteRegistrationAsync(
            _alice, ceremony.Challenge, authenticator.RegistrationJson(ceremony.Challenge, RpId, Origin), label, default);
        return registration.Credential;
    }

    private async Task<PasskeyAssertion> AuthenticateAsync(VirtualAuthenticator authenticator, string? userHandle = "alice")
    {
        var ceremony = Service().BeginAuthentication();
        return await Service().CompleteAuthenticationAsync(
            ceremony.Challenge, authenticator.AssertionJson(ceremony.Challenge, RpId, Origin, userHandle), default);
    }

    private static async Task<PasskeyException> Rejects(Func<Task> act) =>
        (await act.Should().ThrowAsync<PasskeyException>()).Which;

    // ---- registration ----------------------------------------------------

    [Fact]
    public async Task An_es256_passkey_registers_and_is_stored_with_only_the_public_half()
    {
        using var authenticator = VirtualAuthenticator.Es256();

        var credential = await RegisterAsync(authenticator, "My laptop");

        credential.UserId.Should().Be("alice");
        credential.CredentialId.Should().Be(authenticator.CredentialIdBase64Url);
        credential.Label.Should().Be("My laptop");
        credential.BackupEligible.Should().BeTrue();
        credential.BackedUp.Should().BeTrue();
        credential.Aaguid.Should().NotBeNullOrEmpty();
        credential.Transports.Should().Be("internal hybrid");
        CoseKey.Parse(credential.PublicKeyCose).Algorithm.Should().Be(CoseKey.AlgEs256);
    }

    [Fact]
    public async Task An_rs256_passkey_registers_too()
    {
        using var authenticator = VirtualAuthenticator.Rs256();

        var credential = await RegisterAsync(authenticator);

        CoseKey.Parse(credential.PublicKeyCose).Algorithm.Should().Be(CoseKey.AlgRs256);
    }

    [Fact]
    public async Task Registration_offers_the_browser_discoverable_credentials_and_our_algorithms()
    {
        var ceremony = await Service().BeginRegistrationAsync(_alice, default);

        var options = JsonDocument.Parse(ceremony.OptionsJson).RootElement;
        options.GetProperty("rp").GetProperty("id").GetString().Should().Be(RpId);
        options.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString().Should().Be("required");
        options.GetProperty("attestation").GetString().Should().Be("none");
        options.GetProperty("pubKeyCredParams").EnumerateArray()
            .Select(p => p.GetProperty("alg").GetInt32()).Should().Equal(CoseKey.AlgEs256, CoseKey.AlgRs256);
        // The user handle is the opaque account id, never the username.
        var handle = Base64Url.Decode(options.GetProperty("user").GetProperty("id").GetString())!;
        Encoding.UTF8.GetString(handle).Should().Be("alice");
    }

    [Fact]
    public async Task Already_registered_passkeys_are_offered_for_exclusion()
    {
        using var first = VirtualAuthenticator.Es256();
        await RegisterAsync(first);

        var ceremony = await Service().BeginRegistrationAsync(_alice, default);

        JsonDocument.Parse(ceremony.OptionsJson).RootElement
            .GetProperty("excludeCredentials").EnumerateArray()
            .Select(c => c.GetProperty("id").GetString())
            .Should().Equal(first.CredentialIdBase64Url);
    }

    [Fact]
    public async Task The_same_credential_cannot_be_registered_twice()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);

        var error = await Rejects(() => RegisterAsync(authenticator));

        error.Message.Should().Contain("already registered");
    }

    [Fact]
    public async Task A_registration_for_a_different_challenge_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        var ours = (await Service().BeginRegistrationAsync(_alice, default)).Challenge;
        var theirs = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

        var error = await Rejects(() => Service().CompleteRegistrationAsync(
            _alice, ours, authenticator.RegistrationJson(theirs, RpId, Origin), null, default));

        error.Message.Should().Contain("challenge");
    }

    [Fact]
    public async Task A_registration_from_another_origin_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        var ceremony = await Service().BeginRegistrationAsync(_alice, default);

        var error = await Rejects(() => Service().CompleteRegistrationAsync(
            _alice, ceremony.Challenge, authenticator.RegistrationJson(ceremony.Challenge, RpId, "https://evil.example"), null, default));

        error.Message.Should().Contain("Origin");
    }

    [Fact]
    public async Task A_registration_for_another_relying_party_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        var ceremony = await Service().BeginRegistrationAsync(_alice, default);
        var authData = authenticator.AuthenticatorData("evil.example", includeCredential: true);
        var json = JsonSerializer.Serialize(new
        {
            id = authenticator.CredentialIdBase64Url,
            rawId = authenticator.CredentialIdBase64Url,
            response = new
            {
                clientDataJSON = Base64Url.Encode(VirtualAuthenticator.ClientDataJson(ClientData.TypeCreate, ceremony.Challenge, Origin)),
                attestationObject = Base64Url.Encode(VirtualAuthenticator.AttestationObjectBytes(authData)),
            },
            transports = (string[])["internal"],
        });

        var error = await Rejects(() => Service().CompleteRegistrationAsync(_alice, ceremony.Challenge, json, null, default));

        error.Message.Should().Contain("different relying party");
    }

    [Fact]
    public async Task A_registration_that_claims_to_be_an_assertion_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        var ceremony = await Service().BeginRegistrationAsync(_alice, default);
        var json = JsonSerializer.Serialize(new
        {
            id = authenticator.CredentialIdBase64Url,
            rawId = authenticator.CredentialIdBase64Url,
            response = new
            {
                // A "webauthn.get" ceremony type replayed into the registration endpoint.
                clientDataJSON = Base64Url.Encode(VirtualAuthenticator.ClientDataJson(ClientData.TypeGet, ceremony.Challenge, Origin)),
                attestationObject = Base64Url.Encode(
                    VirtualAuthenticator.AttestationObjectBytes(authenticator.AuthenticatorData(RpId, includeCredential: true))),
            },
            transports = (string[])["internal"],
        });

        var error = await Rejects(() => Service().CompleteRegistrationAsync(_alice, ceremony.Challenge, json, null, default));

        error.Message.Should().Contain("clientData.type");
    }

    [Fact]
    public async Task An_authenticator_that_reports_no_user_presence_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        authenticator.Flags = AuthenticatorFlags.None;

        var error = await Rejects(() => RegisterAsync(authenticator));

        error.Message.Should().Contain("user presence");
    }

    [Fact]
    public async Task User_verification_can_be_demanded()
    {
        _options.RequireUserVerification = true;
        using var authenticator = VirtualAuthenticator.Es256();
        authenticator.Flags = AuthenticatorFlags.UserPresent; // presence only, no PIN or biometric

        var error = await Rejects(() => RegisterAsync(authenticator));

        error.Message.Should().Contain("User verification is required");
    }

    [Fact]
    public async Task Unlabelled_passkeys_get_a_name_from_whether_they_sync()
    {
        using var synced = VirtualAuthenticator.Es256();
        using var deviceBound = VirtualAuthenticator.Es256();
        deviceBound.Flags = AuthenticatorFlags.UserPresent | AuthenticatorFlags.UserVerified;

        (await RegisterAsync(synced)).Label.Should().Be("Synced passkey");
        (await RegisterAsync(deviceBound)).Label.Should().Be("Device passkey");
    }

    // ---- authentication --------------------------------------------------

    [Fact]
    public async Task A_registered_passkey_proves_who_its_owner_is()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);
        authenticator.SignCount = 1;

        var assertion = await AuthenticateAsync(authenticator);

        assertion.User.Id.Should().Be("alice");
        assertion.UserVerified.Should().BeTrue();
        assertion.Credential.CredentialId.Should().Be(authenticator.CredentialIdBase64Url);
        assertion.Credential.LastUsedAt.Should().Be(_time.GetUtcNow());
        assertion.Credential.SignCount.Should().Be(1);
    }

    [Fact]
    public async Task An_rs256_passkey_authenticates_too()
    {
        using var authenticator = VirtualAuthenticator.Rs256();
        await RegisterAsync(authenticator);

        (await AuthenticateAsync(authenticator)).User.Id.Should().Be("alice");
    }

    [Fact]
    public async Task Authentication_asks_for_any_discoverable_credential()
    {
        var options = JsonDocument.Parse(Service().BeginAuthentication().OptionsJson).RootElement;

        options.GetProperty("rpId").GetString().Should().Be(RpId);
        // No allowCredentials at all: naming candidates would leak which accounts exist.
        options.TryGetProperty("allowCredentials", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Every_ceremony_gets_a_fresh_challenge()
    {
        var challenges = Enumerable.Range(0, 20).Select(_ => Service().BeginAuthentication().Challenge).ToHashSet();

        challenges.Count.Should().Be(20);
        Base64Url.Decode(challenges.First())!.Length.Should().Be(32);
    }

    [Fact]
    public async Task An_assertion_replayed_against_a_new_challenge_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);
        var captured = authenticator.AssertionJson(
            (Service().BeginAuthentication()).Challenge, RpId, Origin, "alice");

        // A different ceremony means a different challenge, so the captured response no longer fits.
        var fresh = Service().BeginAuthentication().Challenge;
        var error = await Rejects(() => Service().CompleteAuthenticationAsync(fresh, captured, default));

        error.Message.Should().Contain("challenge");
    }

    [Fact]
    public async Task A_tampered_signature_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);
        var ceremony = Service().BeginAuthentication();
        var forged = authenticator.AssertionJson(
            ceremony.Challenge, RpId, Origin, "alice", signatureOverride: RandomNumberGenerator.GetBytes(70));

        var error = await Rejects(() => Service().CompleteAuthenticationAsync(ceremony.Challenge, forged, default));

        error.Message.Should().Contain("signature did not verify");
    }

    [Fact]
    public async Task A_signature_from_a_different_key_is_rejected()
    {
        using var real = VirtualAuthenticator.Es256();
        await RegisterAsync(real);

        // An attacker who knows the credential id signs with their own key.
        using var impostor = VirtualAuthenticator.Es256(real.CredentialId);
        var ceremony = Service().BeginAuthentication();
        var forged = impostor.AssertionJson(ceremony.Challenge, RpId, Origin, "alice");

        var error = await Rejects(() => Service().CompleteAuthenticationAsync(ceremony.Challenge, forged, default));

        error.Message.Should().Contain("signature did not verify");
    }

    [Fact]
    public async Task An_unknown_credential_is_rejected()
    {
        using var stranger = VirtualAuthenticator.Es256();

        var error = await Rejects(() => AuthenticateAsync(stranger));

        error.Message.Should().Contain("No such credential");
    }

    [Fact]
    public async Task A_user_handle_naming_someone_else_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);

        var error = await Rejects(() => AuthenticateAsync(authenticator, userHandle: "bob"));

        error.Message.Should().Contain("user handle");
    }

    [Fact]
    public async Task An_absent_user_handle_is_tolerated()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);

        (await AuthenticateAsync(authenticator, userHandle: null)).User.Id.Should().Be("alice");
    }

    [Fact]
    public async Task An_assertion_for_another_relying_party_is_rejected()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);
        var ceremony = Service().BeginAuthentication();
        var wrongRp = authenticator.AuthenticatorData("evil.example", includeCredential: false);
        var json = authenticator.AssertionJson(ceremony.Challenge, RpId, Origin, "alice", authDataOverride: wrongRp);

        var error = await Rejects(() => Service().CompleteAuthenticationAsync(ceremony.Challenge, json, default));

        error.Message.Should().Contain("different relying party");
    }

    [Fact]
    public async Task A_signature_counter_that_goes_backwards_is_rejected_as_a_possible_clone()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);
        authenticator.SignCount = 5;
        await AuthenticateAsync(authenticator);

        authenticator.SignCount = 4;
        var error = await Rejects(() => AuthenticateAsync(authenticator));

        error.Message.Should().Contain("backwards");
    }

    [Fact]
    public async Task Authenticators_that_never_implement_a_counter_still_work()
    {
        // Most passkey providers report 0 forever; the spec allows it, so repeated zeros must not look like a clone.
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);

        await AuthenticateAsync(authenticator);
        await AuthenticateAsync(authenticator);

        _db.PasskeyCredentials.Single().SignCount.Should().Be(0);
    }

    [Fact]
    public async Task Deleting_a_user_takes_their_passkeys_with_them()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        await RegisterAsync(authenticator);

        _db.Users.Remove(_db.Users.Single(u => u.Id == "alice"));
        _db.SaveChanges();

        _db.PasskeyCredentials.Should().BeEmpty();
        (await Rejects(() => AuthenticateAsync(authenticator))).Message.Should().Contain("No such credential");
    }

    [Fact]
    public async Task Garbage_in_place_of_a_response_is_rejected_rather_than_crashing()
    {
        var ceremony = Service().BeginAuthentication();

        await Rejects(() => Service().CompleteAuthenticationAsync(ceremony.Challenge, "{not json", default));
        await Rejects(() => Service().CompleteAuthenticationAsync(ceremony.Challenge, """{"rawId":"!!!not base64url!!!"}""", default));
    }
}
