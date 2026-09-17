using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Authentication;

/// <summary>Trust anchors for client certificates, loaded once from a PEM bundle or a directory of .pem/.crt/.cer files.</summary>
public sealed class TrustStore(X509Certificate2Collection certificates)
{
    private static readonly string[] Extensions = [".pem", ".crt", ".cer"];

    public X509Certificate2Collection Certificates { get; } = certificates;

    public int Count => Certificates.Count;

    /// <exception cref="FileNotFoundException">When <see cref="CertificateOptions.TrustStore"/> points nowhere.</exception>
    public static TrustStore Load(CertificateOptions options)
    {
        var collection = new X509Certificate2Collection();
        var path = options.TrustStore;
        if (string.IsNullOrWhiteSpace(path))
            return new TrustStore(collection);

        if (Directory.Exists(path))
        {
            var files = Directory.EnumerateFiles(path)
                .Where(f => Extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                .Order(StringComparer.Ordinal);
            foreach (var file in files)
                LoadFile(collection, file);
        }
        else if (File.Exists(path))
        {
            LoadFile(collection, path);
        }
        else
        {
            throw new FileNotFoundException($"Certificate trust store '{path}' was not found.", path);
        }

        return new TrustStore(collection);
    }

    private static void LoadFile(X509Certificate2Collection into, string file)
    {
        var text = File.ReadAllText(file);
        if (text.Contains("-----BEGIN", StringComparison.Ordinal))
            into.ImportFromPem(text);
        else
            into.Add(X509CertificateLoader.LoadCertificateFromFile(file));
    }
}
