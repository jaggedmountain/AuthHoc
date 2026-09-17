namespace AuthHoc.Data;

/// <summary>
/// Resolved database: which provider to use and the provider-native connection string
/// (for <see cref="DatabaseProvider.InMemory"/> the store name).
/// </summary>
public sealed record DatabaseTarget(DatabaseProvider Provider, string ConnectionString);
