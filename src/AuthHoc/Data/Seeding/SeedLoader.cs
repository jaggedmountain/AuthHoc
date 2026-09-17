using Microsoft.Extensions.Hosting;

namespace AuthHoc.Data.Seeding;

/// <summary>Resolves <c>Seed:File</c> (relative to the content root) and <c>Seed:Inline</c> into one merged model.</summary>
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

        return SeedMerger.Merge(fromFile, options.Inline);
    }
}
