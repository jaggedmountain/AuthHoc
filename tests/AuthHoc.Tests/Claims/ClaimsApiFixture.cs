using System.Net.Http.Json;
using AuthHoc.Claims.Api;
using AuthHoc.Data;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Claims;

/// <summary>
/// Boots the app with the header-driven test scheme standing in for the bearer scheme and both Claims-API
/// policies registered, so endpoints can be exercised before Agent E's real policies exist here.
/// </summary>
public sealed class ClaimsApiFixture : IDisposable
{
    public const string AdminScope = "authhoc.admin";

    public AppFactory Factory { get; }

    public ClaimsApiFixture()
    {
        Factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddTestScheme(AuthHocSchemes.Bearer);
                s.AddTestPolicy(AuthHocPolicies.ClientApi, AuthHocSchemes.Bearer);
                s.AddTestPolicy(AuthHocPolicies.UserApi, AuthHocSchemes.Bearer);
            },
        };
    }

    /// <summary>An HttpClient authenticated as the given claims, or anonymous when none are given.</summary>
    public HttpClient Client(params (string Type, string Value)[] claims)
    {
        var client = Factory.CreateClient();
        if (claims.Length > 0)
            client.DefaultRequestHeaders.Add(TestAuth.HeaderName, TestAuth.ClaimsHeader(claims));
        return client;
    }

    public HttpClient AsClient(string clientId, string scope = "api.read") => Client(("client_id", clientId), ("scope", scope));

    public HttpClient AsAdmin(string clientId = "admin-tool") => Client(("client_id", clientId), ("scope", $"api.read {AdminScope}"));

    public HttpClient AsUser(string userId) => Client(("sub", userId));

    public async Task<User> SeedUserAsync(string? username = null, params (string ClientId, string Type, string Value)[] claims)
    {
        var user = Builders.AUser().WithUsername(username ?? $"user-{Guid.NewGuid():n}").Build();
        await SeedAsync(db =>
        {
            db.Users.Add(user);
            db.UserClaims.AddRange(claims.Select(c => new UserClaim
            {
                UserId = user.Id,
                ClientId = c.ClientId,
                Type = c.Type,
                Value = c.Value,
                CreatedAt = FakeTime.Epoch,
            }));
        });
        return user;
    }

    public async Task SeedAsync(Action<AuthHocDbContext> seed)
    {
        using var scope = Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        seed(db);
        await db.SaveChangesAsync();
    }

    public async Task<List<(string ClientId, string Type, string Value)>> StoredClaimsAsync(string userId)
    {
        using var scope = Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        return db.UserClaims.Where(c => c.UserId == userId).AsEnumerable()
            .Select(c => (c.ClientId, c.Type, c.Value))
            .OrderBy(c => c.ClientId).ThenBy(c => c.Type).ThenBy(c => c.Value)
            .ToList();
    }

    public static async Task<List<ClaimDto>> ReadClaimsAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<List<ClaimDto>>())!;

    public static string ClientRoute(string clientId, string userRef) => $"/api/clients/{clientId}/users/{userRef}/claims";

    public void Dispose() => Factory.Dispose();
}
