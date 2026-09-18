using AuthHoc.Domain;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Data;

public class AuthHocDbContext(DbContextOptions<AuthHocDbContext> options) : DbContext(options), IDataProtectionKeyContext
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<Resource> Resources => Set<Resource>();
    public DbSet<UserClaim> UserClaims => Set<UserClaim>();
    public DbSet<Grant> Grants => Set<Grant>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<PasskeyCredential> PasskeyCredentials => Set<PasskeyCredential>();
    public DbSet<Invitation> Invitations => Set<Invitation>();

    /// <summary>Data Protection's own key ring, wrapped by the data-at-rest key. See <see cref="Security.DataAtRestXmlEncryptor"/>.</summary>
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthHocDbContext).Assembly);
    }
}
