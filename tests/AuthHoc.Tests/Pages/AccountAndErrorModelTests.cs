using AuthHoc.Data;
using AuthHoc.Pages;
using AuthHoc.Pages.Account;

namespace AuthHoc.Tests.Pages;

public class AccountAndErrorModelTests
{
    private readonly AuthHocDbContext _db = DbContextFactory.Create();

    [Fact]
    public async Task Account_reads_profile_from_the_cookie_and_totp_state_from_the_store()
    {
        _db.Users.Add(Builders.AUser().WithId("u1").WithTotp("protected").Build());
        await _db.SaveChangesAsync();
        var model = new AccountModel(_db, TimeProvider.System);
        PageTest.Host(model, PageTest.SignedIn(sub: "u1", name: "alice", roles: ["admin", "dev"], amr: ["pwd", "otp"], authTime: 1767268800));

        await model.OnGetAsync(CancellationToken.None);

        model.Username.Should().Be("alice");
        model.Roles.Should().Equal("admin", "dev");
        model.Amr.Should().Equal("pwd", "otp");
        model.AuthTime.Should().Be(DateTimeOffset.FromUnixTimeSeconds(1767268800));
        model.TotpEnabled.Should().BeTrue();
    }

    [Fact]
    public async Task Account_tolerates_a_principal_with_no_stored_user()
    {
        var model = new AccountModel(_db, TimeProvider.System);
        PageTest.Host(model, PageTest.SignedIn(sub: "ghost"));

        await model.OnGetAsync(CancellationToken.None);

        model.TotpEnabled.Should().BeFalse();
    }

    [Theory]
    [InlineData("pwd", "Password")]
    [InlineData("otp", "Authenticator code")]
    [InlineData("x509", "Certificate")]
    [InlineData("pending", "Pending review")]
    [InlineData("swk", "Passkey")]
    [InlineData("user", "User presence")]
    [InlineData("mfa", "Two factors")]
    [InlineData("unrecognised", "unrecognised")]   // anything unmapped shows as-is
    public void Amr_labels(string amr, string label) => AccountModel.DescribeAmr(amr).Should().Be(label);

    [Fact]
    public void Error_maps_oidc_codes_to_friendly_copy()
    {
        var model = new ErrorModel { Error = "access_denied", ErrorDescription = "user said no" };
        PageTest.Host(model);

        model.OnGet();

        model.Title.Should().Be("Access denied");
        model.ErrorDescription.Should().Be("user said no");
        model.FromExceptionHandler.Should().BeFalse();
        model.RequestId.Should().NotBeNullOrEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("something_new")]
    public void Error_falls_back_to_generic_copy(string? code)
    {
        var (title, message) = ErrorModel.Describe(code);

        title.Should().Be("Something went wrong");
        message.Should().NotBeNullOrWhiteSpace();
    }
}
