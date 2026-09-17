namespace AuthHoc.Domain;

/// <summary>An API / audience. Access tokens carry <c>aud</c> = every resource whose scopes intersect the granted scope.</summary>
public class Resource
{
    public required string Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public List<Scope> Scopes { get; set; } = [];
}
