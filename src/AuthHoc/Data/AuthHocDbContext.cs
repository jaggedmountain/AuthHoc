using AuthHoc.Domain;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Data;

public class AuthHocDbContext : DbContext, IDataProtectionKeyContext
{
    public AuthHocDbContext(DbContextOptions<AuthHocDbContext> options) : base(options) { }

    /// <summary>For the provider-specific subclasses in <c>Data/Migrations</c> that own the migration sets.</summary>
    protected AuthHocDbContext(DbContextOptions options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<Resource> Resources => Set<Resource>();
    public DbSet<UserClaim> UserClaims => Set<UserClaim>();
    public DbSet<Grant> Grants => Set<Grant>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<PasskeyCredential> PasskeyCredentials => Set<PasskeyCredential>();
    public DbSet<Invitation> Invitations => Set<Invitation>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<UserToken> UserTokens => Set<UserToken>();

    /// <summary>Data Protection's own key ring, wrapped by the data-at-rest key. See <see cref="Security.DataAtRestXmlEncryptor"/>.</summary>
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthHocDbContext).Assembly);
    }
}
