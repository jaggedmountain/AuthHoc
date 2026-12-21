using System.Net;
using AuthHoc.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;

namespace AuthHoc.Tests.Security;

public class HostTrustTests
{
    private static IHostEnvironment Env(string name) => new HostingEnvironment { EnvironmentName = name };

    private static IReadOnlyList<string> Hosts(string? value) =>
        HostTrust.AllowedHosts(new ConfigurationBuilder().AddInMemoryCollection([new("AllowedHosts", value)]).Build());

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("a.example;*")]
    public void Any_host_reads_as_an_empty_list(string? value) => Hosts(value).Should().BeEmpty();

    [Fact]
    public void Hosts_are_split_and_trimmed() =>
        Hosts(" a.example ; *.t.example ").Should().Equal("a.example", "*.t.example");

    [Fact]
    public void Host_derived_issuers_need_a_host_allowlist()
    {
        var act = () => HostTrust.Validate(new AppSettings(), [], Env(Environments.Production));

        act.Should().Throw<InvalidOperationException>().WithMessage("*AllowedHosts*Oidc:Issuer*");
    }

    [Fact]
    public void Several_issuers_are_fine_once_the_hosts_are_listed() =>
        HostTrust.Validate(new AppSettings(), ["auth.example.com", "*.tenants.example.com"], Env(Environments.Production));

    [Fact]
    public void A_fixed_issuer_needs_no_allowlist() =>
        HostTrust.Validate(new AppSettings { Oidc = { Issuer = "https://auth.example.com" } }, [], Env(Environments.Production));

    [Fact]
    public void Behind_a_proxy_the_proxy_routes_the_hosts_and_no_allowlist_is_needed() =>
        HostTrust.Validate(new AppSettings { Proxy = { UseForwardedHeaders = true } }, [], Env(Environments.Production));

    [Fact]
    public void Private_networks_and_loopback_are_trusted_when_nothing_is_configured() =>
        new ProxyOptions().EffectiveKnownNetworks.Should()
            .Equal("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128");

    [Fact]
    public void Configured_networks_replace_the_default_rather_than_widen_it()
    {
        var proxy = Bind(("Proxy:KnownNetworks:0", "172.20.0.0/16"));

        proxy.EffectiveKnownNetworks.Should().Equal("172.20.0.0/16");
    }

    [Fact]
    public void Configured_proxies_alone_also_replace_the_default()
    {
        var proxy = Bind(("Proxy:KnownProxies:0", "10.1.2.3"));

        proxy.EffectiveKnownNetworks.Should().BeEmpty();
        proxy.KnownProxies.Should().Equal("10.1.2.3");
    }

    private static ProxyOptions Bind(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build()
            .Get<AppSettings>()!.Proxy;

    [Fact]
    public void Development_is_exempt() =>
        HostTrust.Validate(new AppSettings(), [], Env(Environments.Development));

    [Fact]
    public void The_app_refuses_to_start_with_any_host_and_no_issuer()
    {
        using var factory = new AppFactory { Settings = { ["AllowedHosts"] = "*" } };

        var act = () => factory.CreateClient();

        act.Should().Throw<InvalidOperationException>().WithMessage("*AllowedHosts*");
    }

    [Fact]
    public async Task A_host_outside_the_allowlist_is_refused()
    {
        using var factory = new AppFactory();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        request.Headers.Host = "evil.example";

        var response = await factory.CreateClient().SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}
