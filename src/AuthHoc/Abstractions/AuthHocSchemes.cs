namespace AuthHoc.Abstractions;

/// <summary>Authentication scheme names shared across slices.</summary>
public static class AuthHocSchemes
{
    public const string Cookie = "AuthHoc.Session";
    public const string Bearer = "AuthHoc.Bearer";
    public const string Certificate = "AuthHoc.Certificate";
    public const string CertificateHeader = "AuthHoc.CertificateHeader";
}
