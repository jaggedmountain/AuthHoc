using System.Text;
using AuthHoc.Oidc.Authorize;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;

namespace AuthHoc.Tests.Oidc.Authorize;

public class AuthorizeRequestTests
{
    [Fact]
    public async Task BindAsync_merges_form_and_query_with_query_winning()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = "POST";
        ctx.Request.ContentType = "application/x-www-form-urlencoded";
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("client_id=form-client&scope=openid&code_challenge=abc&code_challenge_method=S256"));
        ctx.Request.QueryString = new QueryString("?client_id=query-client&state=xyz");

        var request = await AuthorizeRequest.BindAsync(ctx);

        request!.ClientId.Should().Be("query-client");
        request.Scope.Should().Be("openid");
        request.State.Should().Be("xyz");
        request.CodeChallenge.Should().Be("abc");
        request.CodeChallengeMethod.Should().Be("S256");
    }

    [Fact]
    public void From_reads_consent_denied_marker()
    {
        var request = AuthorizeRequest.From(new Dictionary<string, StringValues>
        {
            ["client_id"] = "c",
            [AuthorizeRequest.ConsentDeniedParameter] = AuthorizeRequest.ConsentDeniedValue,
        });

        request.ConsentDenied.Should().BeTrue();
    }

    [Fact]
    public void ToQueryString_round_trips_every_parameter_and_omits_the_consent_marker()
    {
        var original = new AuthorizeRequest
        {
            ClientId = "spa",
            ResponseType = "code",
            RedirectUri = "https://client.example/cb?x=1",
            Scope = "openid profile",
            State = "s t",
            Nonce = "n",
            ResponseMode = "form_post",
            Prompt = "consent",
            MaxAge = "60",
            LoginHint = "alice",
            CodeChallenge = "challenge",
            CodeChallengeMethod = "S256",
            ConsentDenied = true,
        };

        var query = original.ToQueryString();

        query.Should().StartWith("?client_id=spa");
        query.Should().NotContain(AuthorizeRequest.ConsentDeniedParameter);

        var parsed = QueryHelpers.ParseQuery(query);
        var rebound = AuthorizeRequest.From(parsed);
        rebound.Should().BeEquivalentTo(original with { ConsentDenied = false });
    }

    [Fact]
    public void ToQueryString_is_empty_when_nothing_is_set() =>
        new AuthorizeRequest().ToQueryString().Should().BeEmpty();

    [Theory]
    [InlineData("login", "login", null)]
    [InlineData("login consent", "login", "consent")]
    [InlineData("consent", "login", "consent")]
    [InlineData(null, "login", null)]
    public void WithoutPrompt_removes_only_the_named_token(string? prompt, string remove, string? expected) =>
        new AuthorizeRequest { Prompt = prompt }.WithoutPrompt(remove).Prompt.Should().Be(expected);

    private static string Jwt(string payloadJson) =>
        "eyJhbGciOiJub25lIn0." + Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(System.Text.Encoding.UTF8.GetBytes(payloadJson)) + ".";

    [Fact]
    public void Delivery_hints_come_from_the_request_object_when_absent_outside()
    {
        var request = new AuthorizeRequest { RequestObject = Jwt("""{"response_mode":"form_post","state":"s-in","redirect_uri":"https://evil.example/"}""") };

        var hinted = request.WithRequestObjectDeliveryHints();

        hinted.ResponseMode.Should().Be("form_post");
        hinted.State.Should().Be("s-in");
        hinted.RedirectUri.Should().BeNull("only response_mode and state are ever taken from an unverified object");
    }

    [Fact]
    public void Parameters_outside_the_object_win()
    {
        var request = new AuthorizeRequest { ResponseMode = "query", State = "s-out", RequestObject = Jwt("""{"response_mode":"form_post","state":"s-in"}""") };

        var hinted = request.WithRequestObjectDeliveryHints();

        hinted.ResponseMode.Should().Be("query");
        hinted.State.Should().Be("s-out");
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("a.!!!.b")]
    [InlineData("eyJhbGciOiJub25lIn0.W10.")]   // payload is a JSON array, not an object
    public void Unreadable_objects_leave_the_request_alone(string jwt)
    {
        var request = new AuthorizeRequest { RequestObject = jwt };

        request.WithRequestObjectDeliveryHints().Should().Be(request);
    }

    [Fact]
    public void Claims_parameter_survives_the_login_round_trip()
    {
        var request = new AuthorizeRequest { ClientId = "c", Claims = """{"userinfo":{"email":null}}""" };

        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(request.ToQueryString());

        query["claims"].ToString().Should().Be(request.Claims);
    }
}
