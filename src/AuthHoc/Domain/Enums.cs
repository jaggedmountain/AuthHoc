namespace AuthHoc.Domain;

public enum UserStatus
{
    Active,
    PendingReview,
    Disabled,
}

public enum GrantKind
{
    Code,
    Refresh,
    Consent,

    /// <summary>RFC 8628 device authorization: created by the device, approved (or denied) by the user at the verification page.</summary>
    Device,
}

public enum SecretKind
{
    Sha256,
}
