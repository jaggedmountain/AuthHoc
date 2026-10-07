namespace AuthHoc.Domain;

/// <summary>An API / audience. Access tokens carry <c>aud</c> = every resource whose scopes intersect the granted scope.</summary>
public class Resource
{
    public required string Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public List<Scope> Scopes { get; set; } = [];

    /// <summary>
    /// Declared by the seed, which owns it: every start re-applies the seed's definition, so the Admin API refuses to
    /// change it rather than accept an edit the next restart would silently undo. Cleared when the seed stops
    /// declaring the resource, which hands it over to the Admin API. Same rule as <see cref="Client.SeedManaged"/>.
    /// </summary>
    public bool SeedManaged { get; set; }
}
