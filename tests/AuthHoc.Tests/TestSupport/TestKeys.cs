using AuthHoc.Security;

namespace AuthHoc.Tests.TestSupport;

/// <summary>Data-at-rest keys for tests: a stable default, plus fresh ones for rotation scenarios.</summary>
public static class TestKeys
{
    /// <summary>A fixed key, so a test can re-create an encryptor that reads what an earlier one wrote.</summary>
    public const string Base64 = "Y7hWZ0Qx3n1kLp8vTt2sRu5wXy9AbCdEfGhIjKlMnOo=";

    public static DataAtRestKey Key(string? base64 = null) =>
        DataAtRestKey.Parse(base64 ?? Base64, "test key");

    public static string NewBase64() => DataAtRestKey.Generate();

    /// <summary>An encryptor on the default key, optionally able to read values written under older ones.</summary>
    public static DataAtRestEncryptor Encryptor(string? current = null, params string[] previous) =>
        new(Key(current), previous.Select(p => Key(p)));
}
