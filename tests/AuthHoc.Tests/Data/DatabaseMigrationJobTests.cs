using AuthHoc.Data;

namespace AuthHoc.Tests.Data;

/// <summary>
/// The migrate-only job, as an orchestrator sees it: an exit code, and nothing written that a runtime with
/// different credentials would later have to make sense of.
/// </summary>
public class DatabaseMigrationJobTests
{
    [Fact]
    public async Task An_in_memory_database_is_a_no_op_that_still_succeeds()
    {
        // Nothing to migrate, but failing the job would fail a pod for no reason.
        var exit = await DatabaseMigrationJob.RunAsync(new DatabaseOptions { ConnectionString = "memory://x" });

        exit.Should().Be(0);
    }

    [Fact]
    public async Task It_needs_no_data_at_rest_key()
    {
        // The whole point of a separate job: DDL credentials, none of the runtime secrets. Nothing here reads
        // DataAtRest:EncryptionKey, so its absence cannot fail the job.
        var exit = await DatabaseMigrationJob.RunAsync(new DatabaseOptions { ConnectionString = "memory://x" });

        exit.Should().Be(0);
    }

    [Fact]
    public async Task An_unreachable_database_exits_non_zero_rather_than_throwing()
    {
        // The orchestrator reads the exit code; an unhandled exception would be a crash loop with no signal.
        var options = new DatabaseOptions
        {
            ConnectionString = "postgres://nobody:nobody@127.0.0.1:1/absent?Timeout=1&Command Timeout=1",
        };

        var exit = await DatabaseMigrationJob.RunAsync(options);

        exit.Should().Be(1);
    }

    [Fact]
    public async Task A_malformed_connection_string_exits_non_zero()
    {
        var exit = await DatabaseMigrationJob.RunAsync(new DatabaseOptions { ConnectionString = "bogus" });

        exit.Should().Be(1);
    }
}
