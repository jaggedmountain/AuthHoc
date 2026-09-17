namespace AuthHoc.Data.Seeding;

/// <summary>
/// Concatenates seed sources in order. Later sources win: the importer applies entries sequentially, so an
/// inline user/client/resource with the same key as a file entry overrides it. Claims are a set, so duplicates collapse.
/// </summary>
public static class SeedMerger
{
    public static SeedModel? Merge(params SeedModel?[] sources)
    {
        var present = sources.Where(s => s is not null).Cast<SeedModel>().ToList();
        if (present.Count == 0)
            return null;

        var merged = new SeedModel();
        foreach (var source in present)
        {
            merged.Users.AddRange(source.Users);
            merged.Clients.AddRange(source.Clients);
            merged.Resources.AddRange(source.Resources);
            merged.Claims.AddRange(source.Claims);
        }
        return merged;
    }
}
