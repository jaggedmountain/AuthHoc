namespace AuthHoc.Data;

/// <summary>EF Core provider selected from the connection string scheme or <c>Database:Provider</c>.</summary>
public enum DatabaseProvider
{
    InMemory,
    PostgreSQL,
    SqlServer,
}
