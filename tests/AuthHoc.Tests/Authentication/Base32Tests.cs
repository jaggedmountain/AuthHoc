using System.Security.Cryptography;
using System.Text;
using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class Base32Tests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Encodes_rfc4648_vectors_without_padding(string input, string expected)
    {
        Base32.Encode(Encoding.ASCII.GetBytes(input)).Should().Be(expected);
    }

    [Theory]
    [InlineData("MZXW6YTBOI", "foobar")]
    [InlineData("MZXW6YTBOI======", "foobar")]
    [InlineData("mzxw6ytboi", "foobar")]
    [InlineData("MZXW 6YTB OI", "foobar")]
    [InlineData("MZXW-6YTB-OI", "foobar")]
    public void Decodes_tolerantly(string input, string expected)
    {
        Encoding.ASCII.GetString(Base32.Decode(input)).Should().Be(expected);
    }

    [Fact]
    public void Rejects_characters_outside_the_alphabet()
    {
        var act = () => Base32.Decode("MZXW1");

        act.Should().Throw<FormatException>();
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(20)]
    [InlineData(33)]
    public void Round_trips_random_bytes(int length)
    {
        var bytes = RandomNumberGenerator.GetBytes(length);

        Base32.Decode(Base32.Encode(bytes)).Should().Equal(bytes);
    }
}
