using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Tokens;

namespace AuthHoc.Tests.Oidc.Tokens;

public class RefreshTokenFactoryTests
{
    [Fact]
    public void Token_is_32_random_bytes_as_base64url()
    {
        var handle = RefreshTokenFactory.Create();

        handle.Token.Should().HaveLength(43).And.MatchRegex("^[A-Za-z0-9_-]+$");
        RefreshTokenFactory.Create().Token.Should().NotBe(handle.Token);
    }

    [Fact]
    public void Hash_is_sha256_hex_of_the_token_and_never_the_token_itself()
    {
        var handle = RefreshTokenFactory.Create();

        handle.Hash.Should().Be(handle.Token.Sha256Hex()).And.HaveLength(64);
        handle.Hash.Should().NotContain(handle.Token);
        RefreshTokenFactory.HashOf(handle.Token).Should().Be(handle.Hash);
    }
}
