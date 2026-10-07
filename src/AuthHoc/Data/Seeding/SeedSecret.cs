using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AuthHoc.Data.Seeding;

/// <summary>
/// One seeded client secret. Exactly one source is set:
/// <list type="bullet">
///   <item><see cref="Value"/> — the plaintext.</item>
///   <item><see cref="Hash"/> — its SHA-256 as hex, so AuthHoc's configuration never holds a usable credential.</item>
///   <item><see cref="FromFile"/> — a file holding the plaintext, e.g. a mounted Docker or Kubernetes secret.</item>
///   <item><see cref="FromEnv"/> — an environment variable holding the plaintext.</item>
/// </list>
/// A bare string is accepted too, in JSON and in configuration: plaintext, or <c>{hash}</c>-prefixed hex as before.
/// <see cref="ExpiresAt"/> lets a rotation keep the old secret valid for a known window.
/// </summary>
[TypeConverter(typeof(SeedSecretTypeConverter))]
[JsonConverter(typeof(SeedSecretJsonConverter))]
public sealed class SeedSecret
{
    public const string HashPrefix = "{hash}";

    public string? Value { get; set; }
    public string? Hash { get; set; }
    public string? FromFile { get; set; }
    public string? FromEnv { get; set; }
    public string? Description { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>The string form: plaintext, or <c>{hash}</c> + hex.</summary>
    public static SeedSecret Parse(string text) =>
        text.StartsWith(HashPrefix, StringComparison.Ordinal)
            ? new SeedSecret { Hash = text[HashPrefix.Length..] }
            : new SeedSecret { Value = text };

    public static implicit operator SeedSecret(string text) => Parse(text);
}

/// <summary>Lets <c>Seed:Inline:Clients:0:Secrets:0=…</c> bind a plain value, as configuration did before objects.</summary>
public sealed class SeedSecretTypeConverter : TypeConverter
{
    public override bool CanConvertFrom(ITypeDescriptorContext? context, Type sourceType) =>
        sourceType == typeof(string) || base.CanConvertFrom(context, sourceType);

    public override object? ConvertFrom(ITypeDescriptorContext? context, CultureInfo? culture, object value) =>
        value is string text ? SeedSecret.Parse(text) : base.ConvertFrom(context, culture, value);
}

/// <summary>A JSON string is the short form; a JSON object is the full one.</summary>
public sealed class SeedSecretJsonConverter : JsonConverter<SeedSecret>
{
    public override SeedSecret? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
            return SeedSecret.Parse(reader.GetString()!);

        // Through a plain shape, so this converter is not re-entered for the object form.
        var shape = JsonSerializer.Deserialize<Shape>(ref reader, options)
            ?? throw new JsonException("A client secret must be a string or an object.");
        return new SeedSecret
        {
            Value = shape.Value, Hash = shape.Hash, FromFile = shape.FromFile, FromEnv = shape.FromEnv,
            Description = shape.Description, ExpiresAt = shape.ExpiresAt,
        };
    }

    public override void Write(Utf8JsonWriter writer, SeedSecret value, JsonSerializerOptions options) =>
        JsonSerializer.Serialize(writer, new Shape(value.Value, value.Hash, value.FromFile, value.FromEnv, value.Description, value.ExpiresAt), options);

    private sealed record Shape(string? Value, string? Hash, string? FromFile, string? FromEnv, string? Description, DateTimeOffset? ExpiresAt);
}
