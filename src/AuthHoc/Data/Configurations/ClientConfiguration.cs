using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthHoc.Data.Configurations;

public sealed class ClientConfiguration : IEntityTypeConfiguration<Client>
{
    public void Configure(EntityTypeBuilder<Client> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasMaxLength(128);
        b.Property(x => x.Name).HasMaxLength(256);
        b.Property(x => x.IdTokenScopes).HasMaxLength(2048);
        b.Property(x => x.Secrets).HasJsonConversion();
        b.Property(x => x.RedirectUris).HasJsonConversion();
        b.Property(x => x.PostLogoutRedirectUris).HasJsonConversion();
        b.Property(x => x.FrontchannelLogoutUri).HasMaxLength(2048);
        b.Property(x => x.BackchannelLogoutUri).HasMaxLength(2048);
        b.Property(x => x.Durations).HasJsonObjectConversion();
        b.Ignore(x => x.IsPublic);
    }
}
