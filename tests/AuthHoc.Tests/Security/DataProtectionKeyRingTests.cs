using AuthHoc.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.Internal;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthHoc.Tests.Security;

/// <summary>
/// The Data Protection key ring as a restarted process — or another replica — sees it: read back from the database
/// rather than from the creating process's cache, which never needs the decryptor.
/// </summary>
public class DataProtectionKeyRingTests
{
    [Fact]
    public void Keys_stored_by_one_process_can_be_read_by_the_next()
    {
        using var factory = new AppFactory();
        var services = factory.Services;

        // Creating a key writes it to the database, wrapped by DataAtRestXmlEncryptor.
        services.GetRequiredService<IDataProtectionProvider>().CreateProtector("test").Protect("hello");

        // A fresh key manager reads the ring back from storage, as a restart does, and builds each key's
        // decryptor through Data Protection's own activator — not through DI.
        var reloaded = new XmlKeyManager(
            services.GetRequiredService<IOptions<KeyManagementOptions>>(),
            services.GetRequiredService<IActivator>());

        var keys = reloaded.GetAllKeys();
        keys.Should().NotBeEmpty();
        foreach (var key in keys)
            key.Invoking(k => k.Descriptor).Should().NotThrow("a stored key must decrypt after a restart");
    }

    [Fact]
    public void The_activator_can_build_the_decryptor()
    {
        using var factory = new AppFactory();

        var decryptor = factory.Services.GetRequiredService<IActivator>()
            .CreateInstance(typeof(Microsoft.AspNetCore.DataProtection.XmlEncryption.IXmlDecryptor), typeof(DataAtRestXmlDecryptor).AssemblyQualifiedName!);

        decryptor.Should().BeOfType<DataAtRestXmlDecryptor>();
    }
}
