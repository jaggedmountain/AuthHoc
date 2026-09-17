using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class InvitationConfiguration : IEntityTypeConfiguration<Invitation>
{
    public void Configure(EntityTypeBuilder<Invitation> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
        b.HasIndex(x => x.TokenHash).IsUnique();
        b.Property(x => x.Label).HasMaxLength(256);
        b.Property(x => x.CreatedByUserId).HasMaxLength(64);

        // Two people redeeming the last use at once must not both win: on a relational provider this turns the
        // loser's save into a concurrency failure instead of a second registration.
        b.Property(x => x.UsesRemaining).IsConcurrencyToken();

        b.Ignore(x => x.IsRevoked);
        b.Ignore(x => x.IsExhausted);
    }
}
