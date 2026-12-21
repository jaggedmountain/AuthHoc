using AuthHoc;
using AuthHoc.Data;
using AuthHoc.Security;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

var settings = builder.Configuration.Get<AppSettings>() ?? new AppSettings();

// Database:MigrateOnly is a job, not a server: apply the schema and exit with a code the orchestrator reads.
// It builds none of the app, so it binds no port and writes nothing that would need the runtime secrets.
if (settings.Database.MigrateOnly)
    return await DatabaseMigrationJob.RunAsync(settings.Database);

// Before anything is built: the issuer comes from the request's host unless Oidc:Issuer pins it, so something must
// bound the hosts — a proxy's routing, or AllowedHosts. Fails startup outside Development when neither does.
var allowedHosts = HostTrust.AllowedHosts(builder.Configuration);
HostTrust.Validate(settings, allowedHosts, builder.Environment);

builder.Services.AddSingleton(settings);
builder.Services.AddSingleton(settings.Proxy);
builder.Services.AddSingleton(TimeProvider.System);

// Data at rest first: the key it resolves is what wraps Data Protection, TOTP secrets and signing keys,
// so it has to exist before any of those are registered. A bad or missing key fails startup here.
builder.Services.AddAuthHocData(settings.Database, settings.Seed);
builder.Services.AddDataAtRestProtection(settings.DataAtRest, ConnectionStringParser.Parse(settings.Database));
builder.Services.AddAuthHocAuthentication(settings.Authentication);
builder.Services.AddOidc(settings.Oidc);
builder.Services.AddClaims();
builder.Services.AddAdmin(settings.Admin);
builder.Services.AddSignInRateLimiting(settings.Authentication.RateLimit);
builder.Services.AddRazorPages(o => o.Conventions.AuthorizeFolder("/Admin", AuthHoc.Abstractions.AuthHocPolicies.AdminPages));

if (settings.Proxy.UseForwardedHeaders)
{
    builder.Services.Configure<ForwardedHeadersOptions>(o =>
    {
        o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        o.KnownIPNetworks.Clear();
        o.KnownProxies.Clear();
        foreach (var n in settings.Proxy.EffectiveKnownNetworks)
            o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(n));
        foreach (var p in settings.Proxy.KnownProxies)
            o.KnownProxies.Add(System.Net.IPAddress.Parse(p));
        // Host filtering (AllowedHosts) runs before this middleware and only sees the proxy's Host header, so the
        // same list has to bound X-Forwarded-Host too, or a forwarded host would bypass it.
        foreach (var h in allowedHosts)
            o.AllowedHosts.Add(h);
    });
}

var app = builder.Build();

if (!string.IsNullOrEmpty(settings.PathBase))
    app.UsePathBase(settings.PathBase);

if (settings.Proxy.UseForwardedHeaders)
    app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseSecurityHeaders(settings.Oidc.Path);
app.UseStaticFiles();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapOidc();
app.MapClaims();
app.MapAdmin();
app.MapRazorPages();

app.Run();
return 0;
