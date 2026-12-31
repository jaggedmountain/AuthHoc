using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class SessionConfiguration : IEntityTypeConfiguration<Session>
{
    public void Configure(EntityTypeBuilder<Session> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(64);
        b.Property(x => x.UserId).HasMaxLength(64).IsRequired();
        b.Property(x => x.Amr).HasMaxLength(256);
        b.Property(x => x.UserAgent).HasMaxLength(SessionRecorderLimits.UserAgent);
        b.Property(x => x.RemoteIp).HasMaxLength(64);
        b.Property(x => x.Issuer).HasMaxLength(512);
        b.HasIndex(x => x.UserId);
        // Admin listing and pruning both go by activity.
        b.HasIndex(x => new { x.EndedAt, x.LastSeenAt });
    }
}

/// <summary>Column limits the recorder truncates to.</summary>
public static class SessionRecorderLimits
{
    public const int UserAgent = 512;
}
