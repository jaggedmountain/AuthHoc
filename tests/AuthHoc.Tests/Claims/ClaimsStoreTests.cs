using AuthHoc.Claims;
using AuthHoc.Data;

namespace AuthHoc.Tests.Claims;

public class ClaimsStoreTests
{
    private const string Spa = "spa";
    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly User _user = Builders.AUser().WithId("u1").WithUsername("alice").Build();
    private readonly ClaimsStore _store;

    public ClaimsStoreTests()
    {
        _db.Users.Add(_user);
        _db.SaveChanges();
        _store = new ClaimsStore(_db, FakeTime.At());
    }

    private static IEnumerable<(string Type, string Value)> Pairs(IEnumerable<UserClaim> rows) => rows.Select(c => (c.Type, c.Value));

    [Fact]
    public async Task FindUser_resolves_by_id_then_username()
    {
        (await _store.FindUserAsync("u1", CancellationToken.None))!.Id.Should().Be("u1");
        (await _store.FindUserAsync("alice", CancellationToken.None))!.Id.Should().Be("u1");
        (await _store.FindUserAsync("nobody", CancellationToken.None)).Should().BeNull();
    }

    [Fact]
    public async Task Add_ignores_duplicates_and_stamps_CreatedAt_from_TimeProvider()
    {
        await _store.AddAsync("u1", Spa, [("role", "a"), ("role", "a"), ("role", "b")], CancellationToken.None);
        var result = await _store.AddAsync("u1", Spa, [("role", "b"), ("tenant", "x")], CancellationToken.None);

        Pairs(result).Should().Equal(("role", "a"), ("role", "b"), ("tenant", "x"));
        _db.UserClaims.Should().AllSatisfy(c => c.CreatedAt.Should().Be(FakeTime.Epoch));
    }

    [Fact]
    public async Task Replace_makes_the_set_equal_and_keeps_rows_that_are_still_wanted()
    {
        await _store.AddAsync("u1", Spa, [("role", "a"), ("role", "b")], CancellationToken.None);
        var keptId = _db.UserClaims.Single(c => c.Value == "a").Id;

        var result = await _store.ReplaceAsync("u1", Spa, [("role", "a"), ("tenant", "x")], CancellationToken.None);

        Pairs(result).Should().Equal(("role", "a"), ("tenant", "x"));
        _db.UserClaims.Single(c => c.Value == "a").Id.Should().Be(keptId);
    }

    [Fact]
    public async Task Replace_with_empty_set_clears_only_that_client()
    {
        await _store.AddAsync("u1", Spa, [("role", "a")], CancellationToken.None);
        await _store.AddAsync("u1", "other", [("role", "z")], CancellationToken.None);

        await _store.ReplaceAsync("u1", Spa, [], CancellationToken.None);

        (await _store.ListAsync("u1", Spa, CancellationToken.None)).Should().BeEmpty();
        Pairs(await _store.ListAsync("u1", "other", CancellationToken.None)).Should().Equal(("role", "z"));
    }

    [Fact]
    public async Task Remove_by_type_drops_all_values_and_by_value_drops_one()
    {
        await _store.AddAsync("u1", Spa, [("role", "a"), ("role", "b"), ("tenant", "x")], CancellationToken.None);

        (await _store.RemoveAsync("u1", Spa, "role", "a", CancellationToken.None)).Should().Be(1);
        Pairs(await _store.ListAsync("u1", Spa, CancellationToken.None)).Should().Equal(("role", "b"), ("tenant", "x"));

        await _store.AddAsync("u1", Spa, [("role", "c")], CancellationToken.None);
        (await _store.RemoveAsync("u1", Spa, "role", null, CancellationToken.None)).Should().Be(2);
        Pairs(await _store.ListAsync("u1", Spa, CancellationToken.None)).Should().Equal(("tenant", "x"));

        (await _store.RemoveAsync("u1", Spa, "missing", null, CancellationToken.None)).Should().Be(0);
    }
}
