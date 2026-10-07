using Microsoft.Extensions.Hosting;

namespace AuthHoc.Data.Seeding;

/// <summary>
/// Resolves <c>Seed:File</c> and <c>Seed:Inline</c> into one merged model. Relative paths — the file itself and any
/// secret's <c>FromFile</c> — are taken from the content root.
/// </summary>
public sealed class SeedLoader(SeedOptions options, IHostEnvironment environment)
{
    /// <summary>The merged seed, or <c>null</c> when neither source is configured.</summary>
    public SeedModel? Load()
    {
        SeedModel? fromFile = null;
        if (!string.IsNullOrWhiteSpace(options.File))
        {
            var path = Path.IsPathRooted(options.File)
                ? options.File
                : Path.Combine(environment.ContentRootPath, options.File);
            fromFile = SeedFileReader.Read(path);
        }

        var merged = SeedMerger.Merge(fromFile, options.Inline);
        if (merged is not null)
        {
            foreach (var secret in merged.Clients.SelectMany(c => c.Secrets))
            {
                if (!string.IsNullOrWhiteSpace(secret.FromFile) && !Path.IsPathRooted(secret.FromFile))
                    secret.FromFile = Path.Combine(environment.ContentRootPath, secret.FromFile);
            }
        }

        return merged;
    }
}
