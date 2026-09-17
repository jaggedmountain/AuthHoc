using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class UserClaimConfiguration : IEntityTypeConfiguration<UserClaim>
{
    public void Configure(EntityTypeBuilder<UserClaim> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.UserId).HasMaxLength(64).IsRequired();
        b.Property(x => x.ClientId).HasMaxLength(128).IsRequired();
        b.Property(x => x.Type).HasMaxLength(256).IsRequired();
        b.Property(x => x.Value).HasMaxLength(2048).IsRequired();
        b.HasIndex(x => new { x.UserId, x.ClientId, x.Type, x.Value }).IsUnique();
        b.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
