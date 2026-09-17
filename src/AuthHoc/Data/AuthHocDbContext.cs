using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Data;

public class AuthHocDbContext(DbContextOptions<AuthHocDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<Resource> Resources => Set<Resource>();
    public DbSet<UserClaim> UserClaims => Set<UserClaim>();
    public DbSet<Grant> Grants => Set<Grant>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<PasskeyCredential> PasskeyCredentials => Set<PasskeyCredential>();
    public DbSet<Invitation> Invitations => Set<Invitation>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthHocDbContext).Assembly);
    }
}
