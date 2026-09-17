namespace AuthHoc.Authentication;

public sealed record CertificateValidationResult(bool IsValid, string? Failure)
{
    public static readonly CertificateValidationResult Valid = new(true, null);

    public static CertificateValidationResult Invalid(string failure) => new(false, failure);
}
