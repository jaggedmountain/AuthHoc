namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// A ceremony that did not verify. The message names the step that failed for the log; what reaches the browser is
/// deliberately vague, because a caller probing registration or assertion should not learn which check tripped.
/// </summary>
public sealed class PasskeyException(string message) : Exception(message);
