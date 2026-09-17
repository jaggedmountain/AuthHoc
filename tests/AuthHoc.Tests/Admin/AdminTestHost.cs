using System.Net.Http.Json;
using System.Text.Json;
using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Admin;

/// <summary>
/// Boots the app with the test scheme standing in for the bearer scheme and a permissive Admin policy,
/// on a private InMemory store. (The Phase-0 data stub ignores the connection string, so the store is
/// re-registered here with a unique name to keep parallel test classes isolated.)
/// </summary>
internal static class AdminTestHost
{
    public const string AdminClaims = "sub=admin;scope=authhoc.admin";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static AppFactory CreateFactory()
    {
        var store = Guid.NewGuid().ToString("n");
        return new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddDbContext<AuthHocDbContext>(o => o.UseInMemoryDatabase(store));
                s.AddTestScheme(AuthHocSchemes.Bearer);
                s.AddTestPolicy(AuthHocPolicies.Admin, AuthHocSchemes.Bearer);
            },
        };
    }

    public static HttpClient AdminClient(this AppFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(TestAuth.HeaderName, AdminClaims);
        return client;
    }

    public static async Task SeedAsync(this AppFactory factory, Action<AuthHocDbContext> seed)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        seed(db);
        await db.SaveChangesAsync();
    }

    public static async Task<T> QueryAsync<T>(this AppFactory factory, Func<AuthHocDbContext, Task<T>> query)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        return await query(db);
    }

    public static async Task<T> ReadAsync<T>(this HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<T>(Json))!;

    public static Task<HttpResponseMessage> PatchJsonAsync<T>(this HttpClient client, string url, T body) =>
        client.PatchAsync(url, JsonContent.Create(body, options: Json));
}
