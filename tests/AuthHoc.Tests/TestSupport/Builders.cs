namespace AuthHoc.Tests.TestSupport;

/// <summary>Fluent entity builders with sensible defaults. Usage: <c>new UserBuilder().WithUsername("bob").Build()</c>.</summary>
public static class Builders
{
    public static UserBuilder AUser() => new();
    public static ClientBuilder AClient() => new();
    public static ResourceBuilder AResource() => new();
}

public sealed class UserBuilder
{
    private readonly User _user = new() { Username = "alice", CreatedAt = FakeTime.Epoch };

    public UserBuilder WithId(string id) { _user.Id = id; return this; }
    public UserBuilder WithUsername(string u) { _user.Username = u; return this; }
    public UserBuilder WithPasswordHash(string h) { _user.PasswordHash = h; return this; }
    public UserBuilder WithTotp(string protectedSecret) { _user.TotpSecretProtected = protectedSecret; _user.TotpEnabled = true; return this; }
    public UserBuilder WithCertificate(string? thumbprint, string? subject) { _user.CertificateThumbprint = thumbprint; _user.CertificateSubject = subject; return this; }
    public UserBuilder WithStatus(UserStatus s) { _user.Status = s; return this; }
    public UserBuilder WithRoles(string roles) { _user.Roles = roles; return this; }
    public User Build() => _user;
}

public sealed class ClientBuilder
{
    private readonly Client _client = new()
    {
        Id = "client-1",
        Name = "Client One",
        RedirectUris = ["https://client.example/cb"],
        AllowedGrants = "authorization_code refresh_token client_credentials",
        AllowedScopes = "openid profile email offline_access api.read",
    };

    public ClientBuilder WithId(string id) { _client.Id = id; return this; }
    public ClientBuilder WithSecretHash(string sha256Hex) { _client.Secrets.Add(new ClientSecret { Value = sha256Hex }); return this; }
    public ClientBuilder WithRedirect(params string[] uris) { _client.RedirectUris = [.. uris]; return this; }
    public ClientBuilder WithGrants(string grants) { _client.AllowedGrants = grants; return this; }
    public ClientBuilder WithScopes(string scopes) { _client.AllowedScopes = scopes; return this; }
    public ClientBuilder WithPkce(bool required) { _client.RequirePkce = required; return this; }
    public ClientBuilder SkippingConsent() { _client.SkipConsent = true; return this; }
    public ClientBuilder Disabled() { _client.Enabled = false; return this; }
    public ClientBuilder WithDurations(Action<ClientDurations> configure) { configure(_client.Durations); return this; }
    public Client Build() => _client;
}

public sealed class ResourceBuilder
{
    private readonly Resource _resource = new()
    {
        Id = "api",
        Name = "API",
        Scopes = [new Scope { Name = "api.read", ClaimTypes = "role" }],
    };

    public ResourceBuilder WithId(string id) { _resource.Id = id; return this; }
    public ResourceBuilder WithScope(string name, string claimTypes = "", string? description = null)
    {
        _resource.Scopes.Add(new Scope { Name = name, ClaimTypes = claimTypes, Description = description });
        return this;
    }
    public ResourceBuilder WithoutScopes() { _resource.Scopes.Clear(); return this; }
    public Resource Build() => _resource;
}
