namespace AuthHoc.Abstractions;

/// <summary>
/// Authorization policy names. Defined by the Authentication slice; referenced by endpoints via
/// <c>.RequireAuthorization(AuthHocPolicies.X)</c>.
/// </summary>
public static class AuthHocPolicies
{
    /// <summary>Bearer token carrying <c>Admin:Scope</c>, or cookie session with the admin role.</summary>
    public const string Admin = "AuthHoc.Admin";

    /// <summary>
    /// Cookie session with the admin role: the /Admin pages. Separate from <see cref="Admin"/> so an anonymous visitor
    /// is redirected to sign in rather than answered with a bearer challenge.
    /// </summary>
    public const string AdminPages = "AuthHoc.AdminPages";

    /// <summary>Bearer token issued to a client (has <c>client_id</c>); used by the client Claims API.</summary>
    public const string ClientApi = "AuthHoc.ClientApi";

    /// <summary>Cookie session or bearer token with a <c>sub</c>; used by /api/me.</summary>
    public const string UserApi = "AuthHoc.UserApi";
}
