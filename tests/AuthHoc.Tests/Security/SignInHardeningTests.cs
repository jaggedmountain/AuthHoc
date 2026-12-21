using System.Net;

namespace AuthHoc.Tests.Security;

/// <summary>Response headers and the sign-in rate limit, through the real pipeline.</summary>
public class SignInHardeningTests
{
    [Fact]
    public async Task Pages_refuse_framing_and_sniffing()
    {
        using var factory = new AppFactory();
        var response = await factory.CreateClient().GetAsync("/Login");

        response.Headers.GetValues("X-Frame-Options").Should().Equal("DENY");
        response.Headers.GetValues("Content-Security-Policy").Should().Equal("frame-ancestors 'none'");
        response.Headers.GetValues("X-Content-Type-Options").Should().Equal("nosniff");
        response.Headers.GetValues("Referrer-Policy").Should().Equal("no-referrer");
    }

    [Fact]
    public async Task Protocol_endpoints_stay_frameable_for_silent_renewal()
    {
        using var factory = new AppFactory();
        var response = await factory.CreateClient(new() { AllowAutoRedirect = false }).GetAsync("/oidc/authorize");

        response.Headers.Contains("X-Frame-Options").Should().BeFalse();
        response.Headers.GetValues("X-Content-Type-Options").Should().Equal("nosniff");
    }

    [Fact]
    public async Task Login_posts_beyond_the_limit_are_refused_with_429()
    {
        using var factory = new AppFactory
        {
            Settings =
            {
                ["Authentication:RateLimit:Enabled"] = "true",
                ["Authentication:RateLimit:PermitLimit"] = "2",
                ["Authentication:RateLimit:WindowSeconds"] = "60",
            },
        };
        var client = factory.CreateClient(new() { AllowAutoRedirect = false });
        Task<HttpResponseMessage> Post() => client.PostAsync("/Login", new FormUrlEncodedContent([]));

        // The first two reach the page (and fail antiforgery); the limiter runs before that and stops the third.
        (await Post()).StatusCode.Should().NotBe(HttpStatusCode.TooManyRequests);
        (await Post()).StatusCode.Should().NotBe(HttpStatusCode.TooManyRequests);
        var refused = await Post();

        refused.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        refused.Headers.RetryAfter.Should().NotBeNull();
        (await client.GetAsync("/Login")).StatusCode.Should().Be(HttpStatusCode.OK, "rendering the form is not limited");
    }
}
