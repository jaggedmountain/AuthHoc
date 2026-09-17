using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class PasskeyCredentialConfiguration : IEntityTypeConfiguration<PasskeyCredential>
{
    public void Configure(EntityTypeBuilder<PasskeyCredential> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.UserId).HasMaxLength(64).IsRequired();
        // base64url of an id the spec caps at 1023 bytes; indexed as a string so every provider can match on it.
        b.Property(x => x.CredentialId).HasMaxLength(1400).IsRequired();
        b.HasIndex(x => x.CredentialId).IsUnique();
        b.HasIndex(x => x.UserId);
        b.Property(x => x.Label).HasMaxLength(128);
        b.Property(x => x.Aaguid).HasMaxLength(64);
        b.Property(x => x.Transports).HasMaxLength(128);
        b.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
