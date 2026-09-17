namespace AuthHoc.Data.Seeding;

/// <summary>Rows inserted / modified by one <see cref="SeedImporter.ImportAsync"/>. All zero on a no-op re-import.</summary>
public sealed record SeedImportResult(int Added, int Modified)
{
    public static readonly SeedImportResult Empty = new(0, 0);

    public int Changes => Added + Modified;

    public override string ToString() => $"{Added} added, {Modified} modified";
}
