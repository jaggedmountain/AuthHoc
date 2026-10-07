using AuthHoc.Abstractions;

namespace AuthHoc.Pages.Shared;

/// <summary>
/// What <c>_TotpEnrollment</c> renders: the QR code and manual key for a fresh secret, and a form posting
/// <c>Secret</c> and <c>Code</c> to <paramref name="Handler"/>. Shared by account settings and the sign-in step that
/// enrols users when <c>Authentication:RequireTotp</c> is on.
/// </summary>
public sealed record TotpEnrollmentForm(TotpEnrollment Enrollment, string Handler, string SubmitLabel);
