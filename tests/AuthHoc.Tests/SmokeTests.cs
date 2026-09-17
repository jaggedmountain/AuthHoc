namespace AuthHoc.Tests;

public class SmokeTests
{
    [Fact]
    public async Task App_boots_and_serves_home_page()
    {
        using var factory = new AppFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/");

        response.IsSuccessStatusCode.Should().BeTrue();
        (await response.Content.ReadAsStringAsync()).Should().Contain("AuthHoc");
    }
}
