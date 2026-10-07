using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Security;

/// <summary>
/// Wraps Data Protection's key-ring XML with the data-at-rest key, so the ring can live in the database
/// without the database becoming self-decrypting.
/// </summary>
/// <remarks>
/// Data Protection keeps rotating itself on its own schedule; this only changes how each key sits at rest.
/// A ring entry written under a superseded data-at-rest key simply fails to decrypt, and Data Protection
/// skips it — costing at most a signed-out session, never an unrecoverable secret.
/// </remarks>
public sealed class DataAtRestXmlEncryptor(DataAtRestEncryptor encryptor) : IXmlEncryptor
{
    public const string Purpose = "AuthHoc.DataProtection.KeyRing";
    public const string ElementName = "authhocEncryptedKey";

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        ArgumentNullException.ThrowIfNull(plaintextElement);

        var envelope = encryptor.Protect(plaintextElement.ToString(SaveOptions.DisableFormatting), Purpose);
        return new EncryptedXmlInfo(new XElement(ElementName, envelope), typeof(DataAtRestXmlDecryptor));
    }
}

/// <summary>Counterpart to <see cref="DataAtRestXmlEncryptor"/>.</summary>
/// <remarks>
/// Data Protection does not resolve this from DI: reading a stored key, it builds the decryptor named in the XML
/// through its own activator, which only calls a constructor taking <see cref="IServiceProvider"/> or a
/// parameterless one. Without the former, no key written to the database could be read back — every restart and
/// every other replica lost the ring, signing everyone out. The process that created a key never noticed, because
/// it keeps its own keys in memory already decrypted.
/// </remarks>
public sealed class DataAtRestXmlDecryptor(DataAtRestEncryptor encryptor) : IXmlDecryptor
{
    /// <summary>The constructor Data Protection's activator uses.</summary>
    public DataAtRestXmlDecryptor(IServiceProvider services)
        : this(services.GetRequiredService<DataAtRestEncryptor>())
    {
    }

    public XElement Decrypt(XElement encryptedElement)
    {
        ArgumentNullException.ThrowIfNull(encryptedElement);

        var plaintext = encryptor.UnprotectString(encryptedElement.Value.Trim(), DataAtRestXmlEncryptor.Purpose);
        return XElement.Parse(plaintext, LoadOptions.PreserveWhitespace);
    }
}
