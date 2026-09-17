namespace AuthHoc.Domain;

public class Scope
{
    public required string Name { get; set; }
    public string? Description { get; set; }

    /// <summary>Space-delimited claim types released when this scope is granted.</summary>
    public string ClaimTypes { get; set; } = string.Empty;
}
