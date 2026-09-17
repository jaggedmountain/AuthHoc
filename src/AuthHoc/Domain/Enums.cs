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
}

public enum SecretKind
{
    Sha256,
}
