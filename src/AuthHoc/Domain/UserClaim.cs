namespace AuthHoc.Domain;

/// <summary>
/// A claim about a user, owned by a client. <see cref="ClientId"/> == <see cref="Constants.AuthHocClientId"/>
/// marks the user's own claims; a real client's claims compose over those.
/// Unique on (UserId, ClientId, Type, Value).
/// </summary>
public class UserClaim
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");
    public required string UserId { get; set; }
    public required string ClientId { get; set; }
    public required string Type { get; set; }
    public required string Value { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}
