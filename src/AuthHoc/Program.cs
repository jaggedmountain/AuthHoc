using AuthHoc;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

var settings = builder.Configuration.Get<AppSettings>() ?? new AppSettings();
builder.Services.AddSingleton(settings);
builder.Services.AddSingleton(settings.Proxy);
builder.Services.AddSingleton(TimeProvider.System);

builder.Services.AddAuthHocData(settings.Database, settings.Seed);
builder.Services.AddAuthHocAuthentication(settings.Authentication);
builder.Services.AddOidc(settings.Oidc);
builder.Services.AddClaims();
builder.Services.AddAdmin(settings.Admin);
builder.Services.AddRazorPages();

if (settings.Proxy.UseForwardedHeaders)
{
    builder.Services.Configure<ForwardedHeadersOptions>(o =>
    {
        o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        o.KnownIPNetworks.Clear();
        o.KnownProxies.Clear();
        foreach (var n in settings.Proxy.KnownNetworks)
            o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(n));
        foreach (var p in settings.Proxy.KnownProxies)
            o.KnownProxies.Add(System.Net.IPAddress.Parse(p));
    });
}

var app = builder.Build();

if (!string.IsNullOrEmpty(settings.PathBase))
    app.UsePathBase(settings.PathBase);

if (settings.Proxy.UseForwardedHeaders)
    app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
    app.UseExceptionHandler("/Error");

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapOidc();
app.MapClaims();
app.MapAdmin();
app.MapRazorPages();

app.Run();

/// <summary>Exposed for WebApplicationFactory in tests.</summary>
public partial class Program { }
