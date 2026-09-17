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
    /// Verifies a registration response and stores the credential.
    /// </summary>
    /// <exception cref="Passkey.PasskeyException">The response did not verify.</exception>
    Task<PasskeyCredential> CompleteRegistrationAsync(User user, string challenge, string responseJson, string? label, CancellationToken ct);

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

/// <param name="UserVerified">The authenticator checked a PIN or biometric, not just presence.</param>
public sealed record PasskeyAssertion(User User, PasskeyCredential Credential, bool UserVerified);
