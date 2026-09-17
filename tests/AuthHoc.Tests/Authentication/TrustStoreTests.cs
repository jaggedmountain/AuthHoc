using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class TrustStoreTests : IDisposable
{
    private readonly List<string> _paths = [];

    [Fact]
    public void Unconfigured_store_is_empty()
    {
        TrustStore.Load(new CertificateOptions { TrustStore = null }).Count.Should().Be(0);
    }

    [Fact]
    public void Loads_a_pem_bundle_file()
    {
        var path = Track(TestCertificates.WriteTrustStoreFile(TestCertificates.Ca, TestCertificates.OtherCa));

        var store = TrustStore.Load(new CertificateOptions { TrustStore = path });

        store.Certificates.Select(c => c.Thumbprint).Should()
            .BeEquivalentTo([TestCertificates.Ca.Thumbprint, TestCertificates.OtherCa.Thumbprint]);
    }

    [Fact]
    public void Loads_pem_and_der_files_from_a_directory_ignoring_other_extensions()
    {
        var dir = Track(Path.Combine(Path.GetTempPath(), $"authhoc-trust-{Guid.NewGuid():n}"));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "a.pem"), TestCertificates.Pem(TestCertificates.Ca));
        File.WriteAllBytes(Path.Combine(dir, "b.crt"), TestCertificates.OtherCa.RawData);
        File.WriteAllText(Path.Combine(dir, "notes.txt"), "ignore me");

        var store = TrustStore.Load(new CertificateOptions { TrustStore = dir });

        store.Certificates.Select(c => c.Thumbprint).Should()
            .BeEquivalentTo([TestCertificates.Ca.Thumbprint, TestCertificates.OtherCa.Thumbprint]);
    }

    [Fact]
    public void Missing_path_fails_loudly()
    {
        var act = () => TrustStore.Load(new CertificateOptions { TrustStore = "/nonexistent/authhoc-ca.pem" });

        act.Should().Throw<FileNotFoundException>();
    }

    private string Track(string path)
    {
        _paths.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (var path in _paths)
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
            else if (File.Exists(path))
                File.Delete(path);
        }
    }
}
