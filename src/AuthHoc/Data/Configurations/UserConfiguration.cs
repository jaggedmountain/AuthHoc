using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.Username).HasMaxLength(256).IsRequired();
        b.HasIndex(x => x.Username); // for ordering the admin list; uniqueness lives on the normalized form

        // The database, not a pre-insert check, is what stops two accounts differing only by case. Compared
        // with plain equality so it means the same on every provider regardless of collation.
        b.Property(x => x.NormalizedUsername).HasMaxLength(256).IsRequired();
        b.HasIndex(x => x.NormalizedUsername).IsUnique();
        b.Property(x => x.CertificateThumbprint).HasMaxLength(128);
        b.HasIndex(x => x.CertificateThumbprint);
        b.Property(x => x.CertificateSubject).HasMaxLength(1024);
        b.HasIndex(x => x.CertificateSubject);
        b.Property(x => x.Status).HasConversion<string>().HasMaxLength(32);
        b.Property(x => x.InvitationId).HasMaxLength(64);
    }
}
