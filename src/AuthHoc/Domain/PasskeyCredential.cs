namespace AuthHoc.Domain;

/// <summary>
/// A WebAuthn credential registered by a user. The public key is all the server keeps — the private half never
/// leaves the authenticator, so there is nothing here worth stealing.
/// </summary>
public class PasskeyCredential
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");
    public required string UserId { get; set; }

    /// <summary>The authenticator's credential id, base64url. Unique across all users.</summary>
    public required string CredentialId { get; set; }

    /// <summary>COSE_Key (RFC 8152) as returned by the authenticator. Parsed on each assertion.</summary>
    public required byte[] PublicKeyCose { get; set; }

    /// <summary>Signature counter from the last assertion. Stays 0 for authenticators that do not implement one.</summary>
    public long SignCount { get; set; }

    /// <summary>What the user calls this passkey in the list.</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>Authenticator model id, informational only — attestation is not verified.</summary>
    public string? Aaguid { get; set; }

    /// <summary>Hints from the browser (usb, nfc, ble, internal, hybrid), space-delimited.</summary>
    public string Transports { get; set; } = string.Empty;

    /// <summary>The credential may be synced to other devices (BE flag) and currently is (BS flag).</summary>
    public bool BackupEligible { get; set; }
    public bool BackedUp { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
}
