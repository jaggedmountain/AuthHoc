using Microsoft.AspNetCore.Mvc;

namespace AuthHoc.Pages.Shared;

/// <summary>Open-redirect guard: a <c>returnUrl</c> is honored only when <see cref="IUrlHelper.IsLocalUrl"/> accepts it.</summary>
public static class LocalReturnUrl
{
    /// <summary>App-relative: <c>LocalRedirect</c> adds the PathBase; anything else needs <see cref="IUrlHelper.Content"/>.</summary>
    public const string DefaultAfterSignIn = "~/Account";

    /// <summary>The URL when it is local; otherwise null (dropped).</summary>
    public static string? LocalOrNull(IUrlHelper url, string? returnUrl) =>
        !string.IsNullOrWhiteSpace(returnUrl) && url.IsLocalUrl(returnUrl) ? returnUrl : null;

    /// <summary>The URL when it is local; otherwise <paramref name="fallback"/>.</summary>
    public static string LocalOr(IUrlHelper url, string? returnUrl, string fallback = DefaultAfterSignIn) =>
        LocalOrNull(url, returnUrl) ?? fallback;
}
