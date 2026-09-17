using System.Data.Common;
using AuthHoc.Data;
using Microsoft.Data.SqlClient;
using Npgsql;

namespace AuthHoc.Tests.Data;

public class ConnectionStringParserTests
{
    private static Dictionary<string, string> Keywords(string connectionString)
    {
        var b = new DbConnectionStringBuilder { ConnectionString = connectionString };
        return b.Keys!.Cast<string>().ToDictionary(k => k, k => b[k].ToString()!, StringComparer.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("memory://authhoc", "authhoc")]
    [InlineData("MEMORY://Mixed", "Mixed")]
    [InlineData("memory://3f2a0c9e0b1d4e6f8a7b6c5d4e3f2a1b", "3f2a0c9e0b1d4e6f8a7b6c5d4e3f2a1b")]
    [InlineData("memory://with_underscore/ignored?x=1", "with_underscore")]
    [InlineData("memory://", "authhoc")]
    [InlineData("  memory://padded  ", "padded")]
    public void Memory_scheme_maps_to_InMemory_with_store_name(string input, string expectedName)
    {
        var target = ConnectionStringParser.Parse(input);

        target.Provider.Should().Be(DatabaseProvider.InMemory);
        target.ConnectionString.Should().Be(expectedName);
    }

    [Theory]
    [InlineData("postgres://alice:secret@db.example:5433/authhoc")]
    [InlineData("postgresql://alice:secret@db.example:5433/authhoc")]
    [InlineData("POSTGRES://alice:secret@db.example:5433/authhoc")]
    public void Postgres_schemes_map_to_Npgsql_keywords(string input)
    {
        var target = ConnectionStringParser.Parse(input);

        target.Provider.Should().Be(DatabaseProvider.PostgreSQL);
        target.ConnectionString.Should().Be("Host=db.example;Port=5433;Database=authhoc;Username=alice;Password=secret");
    }

    [Fact]
    public void Postgres_defaults_port_and_omits_missing_credentials()
    {
        var target = ConnectionStringParser.Parse("postgres://db/authhoc");

        target.ConnectionString.Should().Be("Host=db;Port=5432;Database=authhoc");
    }

    [Fact]
    public void Postgres_user_without_password_omits_password()
    {
        var target = ConnectionStringParser.Parse("postgres://alice@db/authhoc");

        Keywords(target.ConnectionString).Should().ContainKey("Username").WhoseValue.Should().Be("alice");
        Keywords(target.ConnectionString).Should().NotContainKey("Password");
    }

    [Fact]
    public void Postgres_query_parameters_are_appended_and_understood_by_Npgsql()
    {
        var target = ConnectionStringParser.Parse("postgres://u:p@db/authhoc?sslmode=Require&Pooling=false&Timeout=7");

        var npgsql = new NpgsqlConnectionStringBuilder(target.ConnectionString);
        npgsql.Host.Should().Be("db");
        npgsql.Port.Should().Be(5432);
        npgsql.Database.Should().Be("authhoc");
        npgsql.Username.Should().Be("u");
        npgsql.Password.Should().Be("p");
        npgsql.SslMode.Should().Be(SslMode.Require);
        npgsql.Pooling.Should().BeFalse();
        npgsql.Timeout.Should().Be(7);
    }

    [Fact]
    public void Postgres_url_encoded_credentials_and_database_are_decoded()
    {
        var target = ConnectionStringParser.Parse("postgres://al%40ice:p%40ss%3Bw%C3%B6rd%3D%22x%22@db/auth%20hoc?application%20name=Auth%26Hoc");

        var npgsql = new NpgsqlConnectionStringBuilder(target.ConnectionString);
        npgsql.Username.Should().Be("al@ice");
        npgsql.Password.Should().Be("p@ss;wörd=\"x\"");
        npgsql.Database.Should().Be("auth hoc");
        npgsql.ApplicationName.Should().Be("Auth&Hoc");
    }

    [Fact]
    public void Postgres_ipv6_host_loses_brackets()
    {
        var target = ConnectionStringParser.Parse("postgres://u:p@[::1]:5432/db");

        Keywords(target.ConnectionString)["Host"].Should().Be("::1");
    }

    [Theory]
    [InlineData("sqlserver://sa:Str0ng@sql.example:1434/authhoc")]
    [InlineData("mssql://sa:Str0ng@sql.example:1434/authhoc")]
    [InlineData("MSSQL://sa:Str0ng@sql.example:1434/authhoc")]
    public void SqlServer_schemes_map_to_SqlClient_keywords(string input)
    {
        var target = ConnectionStringParser.Parse(input);

        target.Provider.Should().Be(DatabaseProvider.SqlServer);
        target.ConnectionString.Should().Be("Server=sql.example,1434;Database=authhoc;User Id=sa;Password=Str0ng");
    }

    [Fact]
    public void SqlServer_without_port_omits_port_suffix()
    {
        var target = ConnectionStringParser.Parse("sqlserver://sql.example/authhoc");

        target.ConnectionString.Should().Be("Server=sql.example;Database=authhoc");
    }

    [Fact]
    public void SqlServer_query_parameters_are_appended_and_understood_by_SqlClient()
    {
        var target = ConnectionStringParser.Parse("sqlserver://sa:p%3Bw@sql:1433/authhoc?TrustServerCertificate=true&Encrypt=false&Connect%20Timeout=9");

        var sql = new SqlConnectionStringBuilder(target.ConnectionString);
        sql.DataSource.Should().Be("sql,1433");
        sql.InitialCatalog.Should().Be("authhoc");
        sql.UserID.Should().Be("sa");
        sql.Password.Should().Be("p;w");
        sql.TrustServerCertificate.Should().BeTrue();
        sql.Encrypt.Should().Be(SqlConnectionEncryptOption.Optional);
        sql.ConnectTimeout.Should().Be(9);
    }

    [Theory]
    [InlineData("InMemory", DatabaseProvider.InMemory)]
    [InlineData("inmemory", DatabaseProvider.InMemory)]
    [InlineData("memory", DatabaseProvider.InMemory)]
    [InlineData("PostgreSQL", DatabaseProvider.PostgreSQL)]
    [InlineData("postgres", DatabaseProvider.PostgreSQL)]
    [InlineData("NPGSQL", DatabaseProvider.PostgreSQL)]
    [InlineData("SqlServer", DatabaseProvider.SqlServer)]
    [InlineData("MSSQL", DatabaseProvider.SqlServer)]
    public void Schemeless_string_uses_Provider_and_passes_connection_string_through(string provider, DatabaseProvider expected)
    {
        const string raw = "Server=.;Database=x;Integrated Security=true";

        var target = ConnectionStringParser.Parse(raw, provider);

        target.Provider.Should().Be(expected);
        target.ConnectionString.Should().Be(raw);
    }

    [Fact]
    public void Schemeless_InMemory_with_empty_string_defaults_store_name()
    {
        var target = ConnectionStringParser.Parse("", "InMemory");

        target.ConnectionString.Should().Be("authhoc");
    }

    [Fact]
    public void Parse_from_DatabaseOptions_uses_both_fields()
    {
        var target = ConnectionStringParser.Parse(new DatabaseOptions { ConnectionString = "Host=x;Database=y", Provider = "PostgreSQL" });

        target.Should().Be(new DatabaseTarget(DatabaseProvider.PostgreSQL, "Host=x;Database=y"));
    }

    [Fact]
    public void Scheme_and_matching_Provider_agree()
    {
        var target = ConnectionStringParser.Parse("postgres://h/db", "postgresql");

        target.Provider.Should().Be(DatabaseProvider.PostgreSQL);
    }

    [Theory]
    [InlineData("Server=.;Database=x", null, "Database:Provider is required")]
    [InlineData("Server=.;Database=x", "", "Database:Provider is required")]
    [InlineData("", null, "Database:Provider is required")]
    [InlineData("Server=.;Database=x", "oracle", "Unknown Database:Provider 'oracle'")]
    [InlineData("", "SqlServer", "Database:ConnectionString is required for provider SqlServer")]
    [InlineData("mysql://u:p@h/db", null, "Unsupported connection string scheme 'mysql://'")]
    [InlineData("postgres://h/db", "SqlServer", "conflicts")]
    [InlineData("postgres:///db", null, "has no host")]
    [InlineData("postgres://h", null, "must name exactly one database")]
    [InlineData("postgres://h/", null, "must name exactly one database")]
    [InlineData("postgres://h/a/b", null, "must name exactly one database")]
    [InlineData("postgres://h:notaport/db", null, "not a valid URL")]
    [InlineData("postgres://h/db?=value", null, "query parameter without a name")]
    [InlineData("sqlserver://u:p@/db", null, "not a valid URL")]
    [InlineData("sqlserver://u:p@ /db", null, "not a valid URL")]
    public void Malformed_input_throws_InvalidOperationException(string input, string? provider, string messagePart)
    {
        var act = () => ConnectionStringParser.Parse(input, provider);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{messagePart}*");
    }

    [Fact]
    public void Error_messages_never_echo_the_password()
    {
        var act = () => ConnectionStringParser.Parse("postgres://alice:hunter2@host");

        act.Should().Throw<InvalidOperationException>()
            .Which.Message.Should().NotContain("hunter2").And.Contain("alice:***@host");
    }

    [Fact]
    public void Null_options_throws()
    {
        var act = () => ConnectionStringParser.Parse((DatabaseOptions)null!);

        act.Should().Throw<ArgumentNullException>();
    }
}
