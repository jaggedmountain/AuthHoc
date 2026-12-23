using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// WebAuthn registration and assertion (§7.1 and §7.2), for passkeys: discoverable credentials, ES256 or RS256,
/// attestation requested as "none" and not verified. Every check that fails throws <see cref="PasskeyException"/>
/// naming the step, so the log says what went wrong while the browser is told only that it did.
/// </summary>
public sealed class PasskeyService(
    AuthHocDbContext db,
    PasskeyOptions options,
    IHttpContextAccessor httpContextAccessor,
    TimeProvider time) : IPasskeyService
{
    private const int ChallengeBytes = 32;

    public async Task<PasskeyCeremony> BeginRegistrationAsync(User user, CancellationToken ct)
    {
        // Offer the authenticator the credentials it already holds for this user so it can refuse a duplicate.
        var existing = await db.PasskeyCredentials
            .Where(c => c.UserId == user.Id)
            .Select(c => c.CredentialId)
            .ToListAsync(ct);

        return Creation(user.Id, user.Username, existing);
    }

    public PasskeyCeremony BeginRegistration(string userId, string username) => Creation(userId, username, []);

    private PasskeyCeremony Creation(string userId, string username, IReadOnlyList<string> existing)
    {
        var rp = CurrentRelyingParty();
        var challenge = NewChallenge();

        var creation = new CredentialCreationOptions(
            Rp: new RelyingPartyEntity(rp.Id, rp.Name),
            User: new UserEntity(
                Id: Base64Url.Encode(Encoding.UTF8.GetBytes(userId)),
                Name: username,
                DisplayName: username),
            Challenge: challenge,
            PubKeyCredParams: [.. CoseKey.SupportedAlgorithms.Select(a => new CredentialParameter(a))],
            Timeout: options.ChallengeLifetimeSeconds * 1000,
            ExcludeCredentials: [.. existing.Select(id => new CredentialDescriptor(id))],
            AuthenticatorSelection: new AuthenticatorSelection(
                ResidentKey: "required",
                RequireResidentKey: true,
                UserVerification: UserVerificationRequirement));

        return new PasskeyCeremony(challenge, JsonSerializer.Serialize(creation, PasskeyJson.Options));
    }

    public async Task<PasskeyRegistration> CompleteRegistrationAsync(
        User user, string challenge, string responseJson, string? label, CancellationToken ct)
    {
        var rp = CurrentRelyingParty();
        var response = PasskeyJson.Parse<RegistrationResponse>(responseJson, "Registration response");
        if (response.Response is null)
            throw new PasskeyException("Registration response has no response member");

        var clientDataBytes = Required(response.Response.ClientDataJson, "clientDataJSON");
        var clientData = ClientData.Parse(clientDataBytes);
        VerifyClientData(clientData, ClientData.TypeCreate, challenge, rp);

        var attestation = AttestationObject.Parse(Required(response.Response.AttestationObject, "attestationObject"));
        var authData = AuthenticatorData.Parse(attestation.AuthenticatorData);
        VerifyAuthenticatorData(authData, rp);

        if (!authData.HasAttestedCredential || authData.CredentialId is null || authData.CredentialPublicKey is null)
            throw new PasskeyException("Registration carried no attested credential data");

        // Parse and discard: storing a key we could never verify an assertion with would be a dead credential.
        _ = CoseKey.Parse(authData.CredentialPublicKey);

        var credentialId = Base64Url.Encode(authData.CredentialId);
        if (await db.PasskeyCredentials.AnyAsync(c => c.CredentialId == credentialId, ct))
            throw new PasskeyException("That credential is already registered");

        var credential = new PasskeyCredential
        {
            UserId = user.Id,
            CredentialId = credentialId,
            PublicKeyCose = authData.CredentialPublicKey,
            SignCount = authData.SignCount,
            Label = Label(label, authData),
            Aaguid = authData.Aaguid is null ? null : new Guid(authData.Aaguid, bigEndian: true).ToString(),
            Transports = string.Join(' ', response.Transports ?? []),
            BackupEligible = authData.BackupEligible,
            BackedUp = authData.BackedUp,
            CreatedAt = time.GetUtcNow(),
        };

        db.PasskeyCredentials.Add(credential);
        await db.SaveChangesAsync(ct);

        return new PasskeyRegistration(credential, authData.UserVerified);
    }

    public PasskeyCeremony BeginAuthentication()
    {
        var rp = CurrentRelyingParty();
        var challenge = NewChallenge();

        // No allowCredentials: the passkey is discoverable, so the authenticator tells us which user it is.
        var request = new CredentialRequestOptions(
            Challenge: challenge,
            RpId: rp.Id,
            Timeout: options.ChallengeLifetimeSeconds * 1000,
            UserVerification: UserVerificationRequirement);

        return new PasskeyCeremony(challenge, JsonSerializer.Serialize(request, PasskeyJson.Options));
    }

    public async Task<PasskeyAssertion> CompleteAuthenticationAsync(string challenge, string responseJson, CancellationToken ct)
    {
        var rp = CurrentRelyingParty();
        var response = PasskeyJson.Parse<AssertionResponse>(responseJson, "Assertion response");
        if (response.Response is null)
            throw new PasskeyException("Assertion response has no response member");

        var clientDataBytes = Required(response.Response.ClientDataJson, "clientDataJSON");
        var clientData = ClientData.Parse(clientDataBytes);
        VerifyClientData(clientData, ClientData.TypeGet, challenge, rp);

        var credentialId = Base64Url.Encode(Required(response.RawId, "rawId"));
        var credential = await db.PasskeyCredentials.FirstOrDefaultAsync(c => c.CredentialId == credentialId, ct)
            ?? throw new PasskeyException("No such credential");

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == credential.UserId, ct)
            ?? throw new PasskeyException("Credential belongs to a user that no longer exists");

        // A discoverable credential reports the user handle it was created with; it must still name the same account.
        if (response.Response.UserHandle is { Length: > 0 } handle)
        {
            var asserted = Encoding.UTF8.GetString(Required(handle, "userHandle"));
            if (!string.Equals(asserted, user.Id, StringComparison.Ordinal))
                throw new PasskeyException("Assertion user handle does not match the stored credential");
        }

        var authDataBytes = Required(response.Response.AuthenticatorData, "authenticatorData");
        var authData = AuthenticatorData.Parse(authDataBytes);
        VerifyAuthenticatorData(authData, rp);

        // WebAuthn §7.2 step 20: the signature covers authenticatorData || SHA-256(clientDataJSON).
        var signed = new byte[authDataBytes.Length + SHA256.HashSizeInBytes];
        authDataBytes.CopyTo(signed, 0);
        SHA256.HashData(clientDataBytes, signed.AsSpan(authDataBytes.Length));

        var key = CoseKey.Parse(credential.PublicKeyCose);
        if (!key.Verify(signed, Required(response.Response.Signature, "signature")))
            throw new PasskeyException("Assertion signature did not verify");

        VerifySignCount(credential, authData);

        credential.SignCount = authData.SignCount;
        credential.LastUsedAt = time.GetUtcNow();
        credential.BackedUp = authData.BackedUp;
        await db.SaveChangesAsync(ct);

        return new PasskeyAssertion(user, credential, authData.UserVerified);
    }

    private string UserVerificationRequirement => options.RequireUserVerification ? "required" : "preferred";

    private RelyingParty CurrentRelyingParty()
    {
        var request = httpContextAccessor.HttpContext?.Request
            ?? throw new PasskeyException("Passkey ceremonies need an HTTP request to derive the relying party");

        return RelyingParty.For(request, options);
    }

    private static string NewChallenge() => Base64Url.Encode(RandomNumberGenerator.GetBytes(ChallengeBytes));

    private static void VerifyClientData(ClientData clientData, string expectedType, string expectedChallenge, RelyingParty rp)
    {
        if (!string.Equals(clientData.Type, expectedType, StringComparison.Ordinal))
            throw new PasskeyException($"clientData.type was '{clientData.Type}', expected '{expectedType}'");

        // The challenge is compared as bytes: browsers may pad base64url differently than we emitted it.
        var presented = Base64Url.Decode(clientData.Challenge) ?? throw new PasskeyException("clientData.challenge is not base64url");
        var expected = Base64Url.Decode(expectedChallenge) ?? throw new PasskeyException("Stored challenge is not base64url");

        if (!CryptographicOperations.FixedTimeEquals(presented, expected))
            throw new PasskeyException("clientData.challenge does not match the challenge we issued");

        if (!rp.Accepts(clientData.Origin))
            throw new PasskeyException($"Origin '{clientData.Origin}' is not accepted for this relying party");
    }

    private void VerifyAuthenticatorData(AuthenticatorData authData, RelyingParty rp)
    {
        var expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(rp.Id));
        if (!CryptographicOperations.FixedTimeEquals(authData.RpIdHash, expectedRpIdHash))
            throw new PasskeyException("Authenticator data is for a different relying party");

        if (!authData.UserPresent)
            throw new PasskeyException("Authenticator did not report user presence");

        if (options.RequireUserVerification && !authData.UserVerified)
            throw new PasskeyException("User verification is required but the authenticator did not perform it");
    }

    /// <summary>
    /// WebAuthn §6.1.1: a counter that fails to advance suggests a cloned authenticator. Many passkey providers
    /// never implement one and report 0 forever, which is explicitly allowed — only a counter that regresses
    /// after having been non-zero is evidence of anything.
    /// </summary>
    private static void VerifySignCount(PasskeyCredential credential, AuthenticatorData authData)
    {
        if (authData.SignCount == 0 && credential.SignCount == 0)
            return;

        if (authData.SignCount <= credential.SignCount)
            throw new PasskeyException(
                $"Signature counter went backwards ({authData.SignCount} after {credential.SignCount}); possible cloned authenticator");
    }

    private static string Label(string? label, AuthenticatorData authData)
    {
        var trimmed = label?.Trim();
        if (!string.IsNullOrEmpty(trimmed))
            return trimmed.Length > 128 ? trimmed[..128] : trimmed;

        return authData.BackupEligible ? "Synced passkey" : "Device passkey";
    }

    private static byte[] Required(string? base64Url, string what) =>
        Base64Url.Decode(base64Url) ?? throw new PasskeyException($"{what} is missing or not base64url");
}
