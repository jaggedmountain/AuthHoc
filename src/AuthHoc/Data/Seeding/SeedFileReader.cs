using System.Text.Json;
using System.Text.Json.Serialization;

namespace AuthHoc.Data.Seeding;

/// <summary>Reads a <see cref="SeedModel"/> from JSON (case-insensitive, enums as strings, comments and trailing commas allowed).</summary>
public static class SeedFileReader
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static SeedModel Read(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Seed file '{path}' does not exist.", path);

        using var stream = File.OpenRead(path);
        return Parse(stream, path);
    }

    public static SeedModel Parse(string json) => Parse(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json)), "<inline json>");

    private static SeedModel Parse(Stream stream, string source)
    {
        try
        {
            return JsonSerializer.Deserialize<SeedModel>(stream, Options)
                ?? throw new InvalidOperationException($"Seed '{source}' is empty.");
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException($"Seed '{source}' is not valid: {e.Message}", e);
        }
    }
}
