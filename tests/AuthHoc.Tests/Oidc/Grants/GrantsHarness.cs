using System.Security.Claims;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Grants;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Grants;

/// <summary>Grant handlers over a private InMemory database with substituted token issuer / claims composer.</summary>
public sealed class GrantsHarness : IDisposable
{
    public const string IssuerUrl = "https://auth.test";

    // RFC 7636 Appendix B
    public const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    public const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// <summary>The subject every seeded grant belongs to.</summary>
    public const string UserId = "alice";

    public GrantsHarness()
    {
        Db = DbContextFactory.Create(DbName);
        Grants = new GrantStore(Db);
        Tokens = new TokenResponseFactory(Issuer, Composer, new ScopeResolver(Db), Grants, Db, Time);

        // Token issuance re-reads the account, so the grants' subject has to exist and be active.
        Db.Users.Add(Builders.AUser().WithId(UserId).WithUsername(UserId).Build());
        Db.SaveChanges();

        Issuer.IssueAccessTokenAsync(Arg.Any<TokenDescriptor>(), Arg.Any<CancellationToken>())
            .Returns(call => "access-for-" + call.Arg<TokenDescriptor>().Subject);
        Issuer.IssueIdTokenAsync(Arg.Any<TokenDescriptor>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns("id-token");
        Composer.ComposeAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<IEnumerable<string>>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<Claim>());
    }

    /// <summary>The InMemory store's name, for a second context standing in for a concurrent request.</summary>
    public string DbName { get; } = Guid.NewGuid().ToString("n");

    public AuthHocDbContext Db { get; }
    public FakeTimeProvider Time { get; } = FakeTime.At();
    public ITokenIssuer Issuer { get; } = Substitute.For<ITokenIssuer>();
    public IClaimsComposer Composer { get; } = Substitute.For<IClaimsComposer>();
    public GrantStore Grants { get; }
    public TokenResponseFactory Tokens { get; }

    public OidcOptions Options { get; } = new();

    public CodeGrantHandler CodeHandler => new(Grants, Tokens, Time);
    public RefreshTokenGrantHandler RefreshHandler => new(Grants, Tokens, Time);
    public ClientCredentialsGrantHandler ClientCredentialsHandler => new(Tokens);
    public DeviceCodeGrantHandler DeviceHandler => new(Grants, Tokens, Options, Time);

    public DateTimeOffset Now => Time.GetUtcNow();

    public Client AddClient(Client client)
    {
        Db.Clients.Add(client);
        Db.SaveChanges();
        return client;
    }

    public Resource AddResource(Resource resource)
    {
        Db.Resources.Add(resource);
        Db.SaveChanges();
        return resource;
    }

    /// <summary>Moves the grants' subject out of <see cref="UserStatus.Active"/>, or removes the row entirely.</summary>
    public void SetUserStatus(UserStatus? status)
    {
        var user = Db.Users.Single(u => u.Id == UserId);
        if (status is null)
            Db.Users.Remove(user);
        else
            user.Status = status.Value;
        Db.SaveChanges();
    }

    /// <summary>A freshly issued authorization code for <paramref name="client"/> with the RFC 7636 challenge.</summary>
    public (Grant Grant, string Code) AddCode(Client client, string scope = "openid profile offline_access api.read", Action<Grant>? configure = null)
    {
        var code = StringHashing.RandomHandle();
        var grant = new Grant
        {
            Kind = GrantKind.Code,
            ClientId = client.Id,
            UserId = UserId,
            HandleHash = code.Sha256Hex(),
            Scope = scope,
            Nonce = "n-1",
            RedirectUri = client.RedirectUris[0],
            CodeChallenge = Challenge,
            CodeChallengeMethod = "S256",
            SessionId = "sid-1",
            AuthTime = Now - TimeSpan.FromMinutes(1),
            CreatedAt = Now,
            ExpiresAt = Now + client.Durations.Code.ParseTimeSpan(),
        };
        configure?.Invoke(grant);
        Db.Grants.Add(grant);
        Db.SaveChanges();
        return (grant, code);
    }

    /// <summary>A live refresh token starting a new chain at <see cref="Now"/>.</summary>
    public (Grant Grant, string Token) AddRefresh(Client client, string scope = "openid offline_access api.read", Action<Grant>? configure = null)
    {
        var token = StringHashing.RandomHandle();
        var grant = new Grant
        {
            Kind = GrantKind.Refresh,
            ClientId = client.Id,
            UserId = UserId,
            HandleHash = token.Sha256Hex(),
            Scope = scope,
            SessionId = "sid-1",
            AuthTime = Now - TimeSpan.FromMinutes(1),
            CreatedAt = Now,
            ExpiresAt = RefreshTokenExpiry.Compute(Now, Now, client.Durations),
            ChainStartedAt = Now,
        };
        grant.ChainId = grant.Id;
        configure?.Invoke(grant);
        Db.Grants.Add(grant);
        Db.SaveChanges();
        return (grant, token);
    }

    /// <summary>A pending device authorization: nobody has approved it and it has never been polled.</summary>
    public (Grant Grant, string DeviceCode, string UserCode) AddDevice(
        Client client, string scope = "openid offline_access api.read", Action<Grant>? configure = null)
    {
        var deviceCode = StringHashing.RandomHandle();
        var userCode = UserCode.Generate();
        var grant = new Grant
        {
            Kind = GrantKind.Device,
            ClientId = client.Id,
            HandleHash = deviceCode.Sha256Hex(),
            UserCodeHash = UserCode.Normalize(userCode)!.Sha256Hex(),
            Scope = scope,
            CreatedAt = Now,
            ExpiresAt = Now + TimeSpan.FromMinutes(Options.DeviceCodeLifetimeMinutes),
        };
        configure?.Invoke(grant);
        Db.Grants.Add(grant);
        Db.SaveChanges();
        return (grant, deviceCode, userCode);
    }

    /// <summary>Marks a device grant approved by <see cref="UserId"/>, the way the verification page does.</summary>
    public void ApproveDevice(Grant grant)
    {
        grant.UserId = UserId;
        grant.AuthTime = Now;
        grant.SessionId = "sid-device";
        Db.SaveChanges();
    }

    public Grant RefreshGrantFor(string token) => Db.Grants.Single(g => g.Kind == GrantKind.Refresh && g.HandleHash == token.Sha256Hex());

    public Grant DeviceGrantFor(string deviceCode) =>
        Db.Grants.Single(g => g.Kind == GrantKind.Device && g.HandleHash == deviceCode.Sha256Hex());

    public TokenDescriptor LastAccessDescriptor() =>
        Issuer.ReceivedCalls().Last(c => c.GetMethodInfo().Name == nameof(ITokenIssuer.IssueAccessTokenAsync)).GetArguments()[0] as TokenDescriptor
        ?? throw new InvalidOperationException("No access token was issued");

    public TokenDescriptor LastIdDescriptor() =>
        Issuer.ReceivedCalls().Last(c => c.GetMethodInfo().Name == nameof(ITokenIssuer.IssueIdTokenAsync)).GetArguments()[0] as TokenDescriptor
        ?? throw new InvalidOperationException("No id token was issued");

    public void Dispose() => Db.Dispose();
}
