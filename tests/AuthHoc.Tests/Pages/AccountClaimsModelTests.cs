using System.Security.Claims;
using AuthHoc.Data;
using AuthHoc.Pages.Account;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

public class AccountClaimsModelTests
{
    private readonly IClaimsComposer _composer = Substitute.For<IClaimsComposer>();
    private readonly AuthHocDbContext _db = DbContextFactory.Create();

    private AccountClaimsModel Model(string sub = "u1", string? clientId = null, string? type = null, string? value = null)
    {
        var model = new AccountClaimsModel(_db, _composer, FakeTime.At()) { ClientId = clientId, NewType = type, NewValue = value };
        PageTest.Host(model, PageTest.SignedIn(sub: sub));
        return model;
    }

    private async Task Seed(params UserClaim[] claims)
    {
        _db.UserClaims.AddRange(claims);
        await _db.SaveChangesAsync();
    }

    private static UserClaim Own(string userId, string type, string value, string clientId = Constants.AuthHocClientId) =>
        new() { UserId = userId, ClientId = clientId, Type = type, Value = value };

    [Fact]
    public async Task Get_lists_only_the_users_own_authhoc_claims_in_order()
    {
        await Seed(Own("u1", "email", "b@x"), Own("u1", "email", "a@x"), Own("u1", "role", "editor", clientId: "spa"), Own("u2", "email", "other@x"));
        var model = Model();

        await model.OnGetAsync(CancellationToken.None);

        model.OwnClaims.Select(c => (c.Type, c.Value)).Should().Equal(("email", "a@x"), ("email", "b@x"));
        model.Composed.Should().BeNull();
    }

    [Fact]
    public async Task Get_with_client_id_shows_the_composed_view()
    {
        _db.Clients.Add(Builders.AClient().WithId("spa").Build());
        await _db.SaveChangesAsync();
        _composer.ComposeAsync("u1", "spa", Arg.Is<IEnumerable<string>>(t => !t.Any()), Arg.Any<CancellationToken>())
            .Returns([new Claim("role", "editor")]);
        var model = Model(clientId: "spa");

        await model.OnGetAsync(CancellationToken.None);

        model.Clients.Should().ContainSingle().Which.Should().Be(("spa", "Client One"));
        model.ComposedClientName.Should().Be("Client One");
        model.Composed.Should().ContainSingle().Which.Should().Match<Claim>(c => c.Type == "role" && c.Value == "editor");
    }

    [Fact]
    public async Task Get_with_unknown_client_id_ignores_it()
    {
        var model = Model(clientId: "ghost");

        await model.OnGetAsync(CancellationToken.None);

        model.ClientId.Should().BeNull();
        model.Composed.Should().BeNull();
        await _composer.DidNotReceiveWithAnyArgs().ComposeAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Add_stores_a_trimmed_authhoc_claim_and_redirects_back()
    {
        var model = Model(clientId: "spa", type: " email ", value: " me@x ");

        var result = await model.OnPostAddAsync(CancellationToken.None);

        var stored = await _db.UserClaims.SingleAsync();
        stored.Should().BeEquivalentTo(new { UserId = "u1", ClientId = Constants.AuthHocClientId, Type = "email", Value = "me@x", CreatedAt = FakeTime.Epoch });
        var redirect = result.Should().BeOfType<RedirectToPageResult>().Which;
        redirect.PageName.Should().Be("/Account/Claims");
        redirect.RouteValues.Should().ContainKey("client_id").WhoseValue.Should().Be("spa");
    }

    [Theory]
    [InlineData("sub")]                 // protocol
    [InlineData("exp")]
    [InlineData("client_id")]
    [InlineData("Role")]                // authorization: a client's to state, not the user's
    [InlineData("department")]          // any non-standard claim
    [InlineData("email_verified")]      // the server says whether it verified an address
    [InlineData("preferred_username")]  // an identifier the server owns
    [InlineData("updated_at")]
    public async Task Add_rejects_claims_a_user_may_not_assert(string type)
    {
        var model = Model(type: type, value: "x");

        var result = await model.OnPostAddAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        (await _db.UserClaims.CountAsync()).Should().Be(0);
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Contain("isn't a claim you can set");
    }

    [Theory]
    [InlineData("name")]
    [InlineData("email")]
    [InlineData("birthdate")]
    [InlineData("locale")]
    public async Task Add_accepts_profile_claims(string type)
    {
        var model = Model(type: type, value: "x");

        await model.OnPostAddAsync(CancellationToken.None);

        (await _db.UserClaims.SingleAsync()).Type.Should().Be(type);
    }

    [Fact]
    public async Task Add_refuses_a_second_value_for_a_single_valued_claim()
    {
        await Model(type: "nickname", value: "al").OnPostAddAsync(CancellationToken.None);

        var second = Model(type: "nickname", value: "alex");
        var result = await second.OnPostAddAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        (await _db.UserClaims.SingleAsync()).Value.Should().Be("al");
        PageTest.ModelErrors(second).Should().ContainSingle().Which.Should().Contain("already have a nickname");
    }

    [Fact]
    public async Task Add_rejects_duplicates()
    {
        await Seed(Own("u1", "email", "me@x"));
        var model = Model(type: "email", value: "me@x");

        var result = await model.OnPostAddAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        (await _db.UserClaims.CountAsync()).Should().Be(1);
        PageTest.ModelErrors(model).Should().ContainSingle().Which.Should().Contain("already have");
    }

    [Fact]
    public async Task Add_with_invalid_input_re_renders_with_the_list()
    {
        await Seed(Own("u1", "email", "me@x"));
        var model = Model(type: "", value: "");
        model.ModelState.AddModelError(nameof(AccountClaimsModel.NewType), "Enter a claim type.");

        var result = await model.OnPostAddAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        model.OwnClaims.Should().HaveCount(1);
        (await _db.UserClaims.CountAsync()).Should().Be(1);
    }

    [Fact]
    public async Task Remove_deletes_only_the_users_own_claim()
    {
        var mine = Own("u1", "email", "me@x");
        var theirs = Own("u2", "email", "them@x");
        var clientOwned = Own("u1", "role", "editor", clientId: "spa");
        await Seed(mine, theirs, clientOwned);

        (await Model().OnPostRemoveAsync(theirs.Id, CancellationToken.None)).Should().BeOfType<RedirectToPageResult>();
        (await Model().OnPostRemoveAsync(clientOwned.Id, CancellationToken.None)).Should().BeOfType<RedirectToPageResult>();
        (await Model().OnPostRemoveAsync("missing", CancellationToken.None)).Should().BeOfType<RedirectToPageResult>();
        (await _db.UserClaims.CountAsync()).Should().Be(3);

        (await Model().OnPostRemoveAsync(mine.Id, CancellationToken.None)).Should().BeOfType<RedirectToPageResult>();
        (await _db.UserClaims.Select(c => c.Id).ToListAsync()).Should().BeEquivalentTo([theirs.Id, clientOwned.Id]);
    }
}
