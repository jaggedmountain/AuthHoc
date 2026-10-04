using AuthHoc.Oidc.Authorize;

namespace AuthHoc.Tests.Oidc.Authorize;

public class ClaimsRequestTests
{
    [Fact]
    public void Absent_parameter_is_an_empty_request()
    {
        ClaimsRequest.TryParse(null, out var request).Should().BeTrue();
        request.IsEmpty.Should().BeTrue();
        request.Serialize().Should().BeNull();
    }

    [Fact]
    public void Names_are_read_per_destination_and_values_ignored()
    {
        const string json = """{"userinfo":{"email":{"essential":true},"name":null},"id_token":{"auth_time":{"essential":true}}}""";

        ClaimsRequest.TryParse(json, out var request).Should().BeTrue();

        request.UserInfo.Should().Equal("email", "name");
        request.IdToken.Should().Equal("auth_time");
    }

    [Fact]
    public void Round_trips_through_the_stored_form()
    {
        ClaimsRequest.TryParse("""{"userinfo":{"email":null},"id_token":{"name":null}}""", out var request);

        var stored = ClaimsRequest.Deserialize(request.Serialize());

        stored.UserInfo.Should().Equal("email");
        stored.IdToken.Should().Equal("name");
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"userinfo":["email"]}""")]
    [InlineData("""{"id_token":"name"}""")]
    public void Malformed_input_is_rejected(string json) =>
        ClaimsRequest.TryParse(json, out _).Should().BeFalse();

    [Fact]
    public void Unknown_members_are_ignored() =>
        ClaimsRequest.TryParse("""{"something_else":{}}""", out var r).Should().BeTrue();
}
