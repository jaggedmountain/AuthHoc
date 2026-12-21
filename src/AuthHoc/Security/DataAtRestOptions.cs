namespace AuthHoc.Security;

/// <summary>
/// The single secret a deployment must carry. Everything else — Data Protection keys, OIDC signing keys —
/// is generated and rotated by the app itself; this is the one value that has to survive, because without it
/// TOTP enrollments cannot be recovered.
/// </summary>
public sealed class DataAtRestOptions
{
    /// <summary>32 random bytes, base64. <c>openssl rand -base64 32</c>.</summary>
    public string? EncryptionKey { get; set; }

    /// <summary>
    /// Keys this deployment used before. Values still encrypted under one of them are re-wrapped with
    /// <see cref="EncryptionKey"/> at startup; once the migration reports nothing left, a key can be dropped.
    /// </summary>
    public List<string> PreviousEncryptionKeys { get; set; } = [];

    /// <summary>
    /// Keep Data Protection keys on the file system instead of in the database. The database is the default
    /// because it needs no shared volume and works across replicas as-is.
    /// </summary>
    public bool KeysOnFileSystem { get; set; }
}
