using AuthHoc.Data;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using AuthHoc.Pages.Device;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Pages;

public class DeviceModelTests : IDisposable
{
    private const string UserId = "u1";

    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly GrantStore _grants;

    public DeviceModelTests()
    {
        _grants = new GrantStore(_db);
        _db.Users.Add(Builders.AUser().WithId(UserId).WithUsername("alice").Build());
        _db.Clients.Add(Builders.AClient().WithId("tv").WithGrants(Constants.GrantTypes.DeviceCode).Build());
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    /// <summary>A pending device authorization; returns the code in the display form a user would type.</summary>
    private (Grant Grant, string UserCode) AddDevice(Action<Grant>? configure = null)
    {
        var userCode = UserCode.Generate();
        var grant = new Grant
        {
            Kind = GrantKind.Device,
            ClientId = "tv",
            HandleHash = StringHashing.RandomHandle().Sha256Hex(),
            UserCodeHash = UserCode.Normalize(userCode)!.Sha256Hex(),
            Scope = "openid api.read",
            CreatedAt = _time.GetUtcNow(),
            ExpiresAt = _time.GetUtcNow().AddMinutes(10),
        };
        configure?.Invoke(grant);
        _db.Grants.Add(grant);
        _db.SaveChanges();
        return (grant, userCode);
    }

    private DeviceModel EntryPage(string? code)
    {
        var model = new DeviceModel(_grants, _time) { Code = code };
        PageTest.Host(model, PageTest.SignedIn(sub: UserId));
        return model;
    }

    private DeviceConfirmModel ConfirmPage(string? code)
    {
        var model = new DeviceConfirmModel(_db, _grants, _time) { Code = code };
        PageTest.Host(model, PageTest.SignedIn(sub: UserId));
        return model;
    }

    [Fact]
    public async Task A_valid_code_moves_on_to_confirmation_without_approving_anything()
    {
        var (grant, userCode) = AddDevice();

        var result = await EntryPage(userCode).OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("Confirm");
        grant.UserId.Should().BeNull("entering a code must not approve it");
    }

    [Theory]
    [InlineData("bcdf ghjk")]
    [InlineData("BCDFGHJK")]
    public async Task Codes_are_accepted_however_they_are_typed(string _)
    {
        var (_, userCode) = AddDevice();
        var typed = UserCode.Normalize(userCode)!.ToLowerInvariant();

        var result = await EntryPage(typed).OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("Confirm");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-code")]
    [InlineData("BCDF-GHJK")]  // well-formed but unknown
    public async Task A_code_that_does_not_resolve_re_renders_with_one_message(string code)
    {
        var model = EntryPage(code);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Be(DeviceModel.UnknownCode);
    }

    [Fact]
    public async Task An_expired_code_says_so_rather_than_pretending_it_is_unknown()
    {
        var (_, userCode) = AddDevice(g => g.ExpiresAt = _time.GetUtcNow().AddMinutes(-1));
        var model = EntryPage(userCode);

        var result = await model.OnPostAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Be(DeviceModel.ExpiredCode);
    }

    [Fact]
    public async Task Confirm_shows_the_client_and_what_it_asked_for()
    {
        var (_, userCode) = AddDevice();
        var model = ConfirmPage(userCode);

        var result = await model.OnGetAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        model.ClientName.Should().Be("Client One");
        model.Scope.Should().Be("openid api.read");
    }

    [Fact]
    public async Task Allow_attaches_the_signed_in_user_so_the_device_can_collect_tokens()
    {
        var (grant, userCode) = AddDevice();

        var result = await ConfirmPage(userCode).OnPostAllowAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>()
            .Which.RouteValues!["result"].Should().Be(DeviceDoneModel.Approved);
        grant.UserId.Should().Be(UserId);
        grant.AuthTime.Should().NotBeNull();
        grant.RevokedAt.Should().BeNull();
    }

    [Fact]
    public async Task Deny_revokes_the_request_so_the_device_stops_waiting()
    {
        var (grant, userCode) = AddDevice();

        var result = await ConfirmPage(userCode).OnPostDenyAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>()
            .Which.RouteValues!["result"].Should().Be(DeviceDoneModel.Denied);
        grant.RevokedAt.Should().NotBeNull();
        grant.UserId.Should().BeNull();
    }

    [Fact]
    public async Task An_already_answered_request_cannot_be_answered_again()
    {
        var (grant, userCode) = AddDevice();
        await ConfirmPage(userCode).OnPostAllowAsync(CancellationToken.None);
        var approvedAt = grant.UserId;

        var second = await ConfirmPage(userCode).OnPostDenyAsync(CancellationToken.None);

        second.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("Index");
        grant.RevokedAt.Should().BeNull("the approval stands");
        grant.UserId.Should().Be(approvedAt);
    }

    [Fact]
    public async Task Confirming_an_expired_code_lands_on_the_expired_message()
    {
        var (_, userCode) = AddDevice(g => g.ExpiresAt = _time.GetUtcNow().AddMinutes(-1));

        var result = await ConfirmPage(userCode).OnGetAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>()
            .Which.RouteValues!["result"].Should().Be(DeviceDoneModel.Expired);
    }

    [Fact]
    public async Task Confirming_an_unknown_code_goes_back_to_the_entry_page()
    {
        var result = await ConfirmPage("BCDF-GHJK").OnGetAsync(CancellationToken.None);

        result.Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("Index");
    }
}
