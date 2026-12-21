using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class GrantConfiguration : IEntityTypeConfiguration<Grant>
{
    public void Configure(EntityTypeBuilder<Grant> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.Kind).HasConversion<string>().HasMaxLength(16);
        b.Property(x => x.ClientId).HasMaxLength(128).IsRequired();
        b.Property(x => x.UserId).HasMaxLength(64);
        b.Property(x => x.HandleHash).HasMaxLength(128);
        // Unique: a handle names exactly one grant, which FindByHandleAsync assumes. SQL Server filters out NULLs
        // (consent grants have no handle); PostgreSQL never treats NULLs as duplicates.
        b.HasIndex(x => x.HandleHash).IsUnique();

        // Single use is enforced by the database, not by a read-then-write: the UPDATE that burns a code or refresh
        // token only matches while ConsumedAt is still what was read, so of two concurrent redemptions exactly one
        // saves and the other gets DbUpdateConcurrencyException (see TokenResponseFactory).
        b.Property(x => x.ConsumedAt).IsConcurrencyToken();
        b.HasIndex(x => new { x.Kind, x.UserId, x.ClientId });
        b.Property(x => x.Scope).HasMaxLength(2048);
        b.Property(x => x.RedirectUri).HasMaxLength(2048);
        b.Property(x => x.CodeChallengeMethod).HasMaxLength(16);
        b.Property(x => x.Amr).HasMaxLength(256);
        b.Property(x => x.ClaimsRequest).HasMaxLength(8192);
        b.Property(x => x.ChainId).HasMaxLength(64);
        b.HasIndex(x => x.ChainId);
        b.Property(x => x.UserCodeHash).HasMaxLength(128);
        b.HasIndex(x => x.UserCodeHash);
    }
}
