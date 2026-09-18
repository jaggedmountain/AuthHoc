using System.Text;
using AuthHoc.Security;

namespace AuthHoc.Tests.Security;

public class DataAtRestEncryptorTests
{
    private const string Purpose = "AuthHoc.Totp";

    [Fact]
    public void A_round_trip_returns_what_went_in()
    {
        var encryptor = TestKeys.Encryptor();

        var envelope = encryptor.Protect("JBSWY3DPEHPK3PXP", Purpose);

        envelope.Should().StartWith("AH1.").And.NotContain("JBSWY3DPEHPK3PXP");
        encryptor.UnprotectString(envelope, Purpose).Should().Be("JBSWY3DPEHPK3PXP");
    }

    [Fact]
    public void Binary_payloads_round_trip_too()
    {
        var encryptor = TestKeys.Encryptor();
        var payload = Encoding.UTF8.GetBytes("pkcs8-ish bytes \0ÿ");

        encryptor.Unprotect(encryptor.Protect(payload, Purpose), Purpose).Should().Equal(payload);
    }

    [Fact]
    public void The_same_value_encrypts_differently_every_time()
    {
        var encryptor = TestKeys.Encryptor();

        var first = encryptor.Protect("same", Purpose);
        var second = encryptor.Protect("same", Purpose);

        first.Should().NotBe(second, "a fresh nonce each time");
        encryptor.UnprotectString(second, Purpose).Should().Be("same");
    }

    [Fact]
    public void Envelopes_name_the_key_that_wrote_them()
    {
        var encryptor = TestKeys.Encryptor();

        var envelope = encryptor.Protect("x", Purpose);

        envelope.Split('.')[1].Should().Be(encryptor.CurrentKeyId);
        encryptor.NeedsRewrap(envelope).Should().BeFalse();
    }

    [Fact]
    public void A_value_from_another_key_is_refused()
    {
        var mine = TestKeys.Encryptor();
        var theirs = TestKeys.Encryptor(TestKeys.NewBase64());

        var envelope = theirs.Protect("secret", Purpose);

        var act = () => mine.UnprotectString(envelope, Purpose);
        act.Should().Throw<DataAtRestException>().WithMessage("*not configured*");
    }

    [Fact]
    public void A_value_from_a_previous_key_is_readable_and_flagged_for_rewrap()
    {
        var old = TestKeys.NewBase64();
        var envelope = TestKeys.Encryptor(old).Protect("secret", Purpose);

        var current = TestKeys.Encryptor(TestKeys.Base64, old);

        current.UnprotectString(envelope, Purpose).Should().Be("secret");
        current.NeedsRewrap(envelope).Should().BeTrue();
        current.NeedsRewrap(current.Protect("secret", Purpose)).Should().BeFalse();
    }

    [Fact]
    public void A_value_wrapped_for_one_purpose_cannot_be_unwrapped_as_another()
    {
        // Purpose is bound in as associated data, so a TOTP blob cannot be passed off as signing-key material
        // even by someone who can write to the database.
        var encryptor = TestKeys.Encryptor();
        var envelope = encryptor.Protect("secret", "AuthHoc.Totp");

        var act = () => encryptor.UnprotectString(envelope, "AuthHoc.SigningKey");
        act.Should().Throw<DataAtRestException>().WithMessage("*did not authenticate*");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-envelope")]
    [InlineData("AH1.short")]
    [InlineData("AH2.abc.def.ghi")]
    [InlineData("AH1.abc.!!!.###")]
    public void Malformed_input_is_rejected_rather_than_crashing(string envelope)
    {
        var encryptor = TestKeys.Encryptor();

        encryptor.TryUnprotectString(envelope, Purpose, out var plaintext).Should().BeFalse();
        plaintext.Should().BeNull();
    }

    [Fact]
    public void Tampering_with_the_ciphertext_is_detected()
    {
        var encryptor = TestKeys.Encryptor();
        var parts = encryptor.Protect("secret", Purpose).Split('.');

        // Flip a character in the sealed payload; GCM's tag should catch it.
        var body = parts[3].ToCharArray();
        body[0] = body[0] == 'A' ? 'B' : 'A';
        var tampered = string.Join('.', parts[0], parts[1], parts[2], new string(body));

        encryptor.TryUnprotectString(tampered, Purpose, out _).Should().BeFalse();
    }

    [Fact]
    public void Only_a_current_envelope_is_exempt_from_rewrap()
    {
        var encryptor = TestKeys.Encryptor();

        encryptor.NeedsRewrap(null).Should().BeFalse();
        encryptor.NeedsRewrap("").Should().BeFalse();
        encryptor.NeedsRewrap("legacy-value-from-somewhere-else").Should().BeFalse("not an envelope at all");
    }
}

public class DataAtRestKeyTests
{
    [Fact]
    public void A_generated_key_parses_and_is_32_bytes()
    {
        var generated = DataAtRestKey.Generate();

        var key = DataAtRestKey.Parse(generated, "test");
        key.Material.Length.Should().Be(32);
        Convert.FromBase64String(generated).Length.Should().Be(32);
    }

    [Fact]
    public void Key_ids_are_stable_for_the_same_material_and_differ_otherwise()
    {
        DataAtRestKey.Parse(TestKeys.Base64, "a").Id.Should().Be(DataAtRestKey.Parse(TestKeys.Base64, "b").Id);
        DataAtRestKey.Parse(TestKeys.NewBase64(), "a").Id.Should().NotBe(DataAtRestKey.Parse(TestKeys.Base64, "b").Id);
    }

    [Fact]
    public void A_key_id_does_not_leak_the_key()
    {
        var key = DataAtRestKey.Parse(TestKeys.Base64, "test");

        key.Id.Length.Should().Be(16);
        TestKeys.Base64.Should().NotContain(key.Id);
    }

    [Theory]
    [InlineData(null, "is not set")]
    [InlineData("", "is not set")]
    [InlineData("   ", "is not set")]
    [InlineData("not base64 at all!", "is not valid base64")]
    [InlineData("c2hvcnQ=", "expected exactly 32")]
    public void A_bad_key_fails_with_an_explanation(string? value, string expected)
    {
        var act = () => DataAtRestKey.Parse(value, "DataAtRest:EncryptionKey");

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{expected}*")
            .And.Message.Should().Contain("openssl rand -base64 32", "the message should say how to make one");
    }
}
