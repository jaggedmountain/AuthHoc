namespace AuthHoc.Security;

/// <summary>
/// Which hosts the app believes. With <c>Oidc:Issuer</c> unset the issuer — and every URL in the discovery document,
/// the device <c>verification_uri</c> and the tokens' <c>iss</c> — comes from the request's host, which is how one
/// deployment serves several issuers. That is only safe when something bounds the set of hosts:
/// <list type="bullet">
///   <item>behind a reverse proxy (<c>Proxy:UseForwardedHeaders</c>), the proxy's routing does — it only forwards the
///   domains it has routes for. Forwarded headers are believed only from <see cref="ProxyOptions.EffectiveKnownNetworks"/>;</item>
///   <item>exposed directly, nothing does unless <c>AllowedHosts</c> lists the domains, so outside Development startup
///   refuses <c>AllowedHosts=*</c> without a fixed <c>Oidc:Issuer</c>.</item>
/// </list>
/// </summary>
public static class HostTrust
{
    /// <summary>
    /// The <c>AllowedHosts</c> entries (semicolon-separated, <c>*.example.com</c> wildcards allowed). Empty means any
    /// host: unset, blank, or containing <c>*</c>.
    /// </summary>
    public static IReadOnlyList<string> AllowedHosts(IConfiguration configuration)
    {
        var hosts = (configuration["AllowedHosts"] ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return hosts.Contains("*") ? [] : hosts;
    }

    /// <exception cref="InvalidOperationException">The host configuration, with what to set instead.</exception>
    public static void Validate(AppSettings settings, IReadOnlyList<string> allowedHosts, IHostEnvironment environment)
    {
        if (environment.IsDevelopment() || settings.Proxy.UseForwardedHeaders)
            return;

        if (string.IsNullOrWhiteSpace(settings.Oidc.Issuer) && allowedHosts.Count == 0)
        {
            throw new InvalidOperationException(
                "Unsafe host configuration: Oidc:Issuer is unset, so the issuer is taken from each request's host, " +
                "AllowedHosts accepts any host, and no reverse proxy (Proxy:UseForwardedHeaders) stands in front to " +
                "route only known domains. Set AllowedHosts to the domains this server answers for (e.g. " +
                "\"auth.example.com;*.tenants.example.com\") to serve several issuers, set Oidc:Issuer to serve one, " +
                "or put the app behind a proxy.");
        }
    }
}
