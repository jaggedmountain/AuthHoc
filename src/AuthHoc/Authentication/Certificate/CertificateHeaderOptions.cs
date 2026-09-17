using Microsoft.AspNetCore.Authentication;

namespace AuthHoc.Authentication;

/// <summary>
/// Scheme options for <see cref="CertificateHeaderHandler"/>. Header names and trust settings come from the
/// <see cref="CertificateOptions"/> singleton, so nothing lives here beyond the base scheme options.
/// </summary>
public sealed class CertificateHeaderOptions : AuthenticationSchemeOptions;
