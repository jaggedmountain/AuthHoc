using AuthHoc.Domain;

namespace AuthHoc.Abstractions;

/// <summary>
/// The two WebAuthn ceremonies. Each begins by handing the browser some options containing a fresh challenge;
/// the caller is responsible for remembering that challenge and presenting it back on completion.
/// </summary>
public interface IPasskeyService
{
    /// <summary>Options for <c>navigator.credentials.create()</c>, excluding the user's existing passkeys.</summary>
    Task<PasskeyCeremony> BeginRegistrationAsync(User user, CancellationToken ct);

    /// <summary>
    /// Options for <c>navigator.credentials.create()</c> for an account that does not exist yet. The caller chooses
    /// its id, which the passkey keeps as its user handle, so the account must later be created with exactly this id.
    /// </summary>
    PasskeyCeremony BeginRegistration(string userId, string username);

    /// <summary>
    /// Verifies a registration response and stores the credential, in the same save as anything else the caller has
    /// pending on the context (a new account, an invitation use).
    /// </summary>
    /// <exception cref="Passkey.PasskeyException">The response did not verify.</exception>
    Task<PasskeyRegistration> CompleteRegistrationAsync(User user, string challenge, string responseJson, string? label, CancellationToken ct);

    /// <summary>Options for <c>navigator.credentials.get()</c>. No credential list: the passkey names its own user.</summary>
    PasskeyCeremony BeginAuthentication();

    /// <summary>
    /// Verifies an assertion and returns who it proves.
    /// </summary>
    /// <exception cref="Passkey.PasskeyException">The response did not verify.</exception>
    Task<PasskeyAssertion> CompleteAuthenticationAsync(string challenge, string responseJson, CancellationToken ct);
}

/// <param name="Challenge">Base64url; the caller stashes this and passes it back on completion.</param>
/// <param name="OptionsJson">Ready to hand to the browser as the <c>publicKey</c> member.</param>
public sealed record PasskeyCeremony(string Challenge, string OptionsJson);

/// <param name="UserVerified">The authenticator checked a PIN or biometric while creating the credential.</param>
public sealed record PasskeyRegistration(PasskeyCredential Credential, bool UserVerified);

/// <param name="UserVerified">The authenticator checked a PIN or biometric, not just presence.</param>
public sealed record PasskeyAssertion(User User, PasskeyCredential Credential, bool UserVerified);
