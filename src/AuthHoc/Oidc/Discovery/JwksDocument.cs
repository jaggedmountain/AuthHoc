using System.Text.Json.Serialization;
using AuthHoc.Oidc.Keys;

namespace AuthHoc.Oidc.Discovery;

/// <summary>RFC 7517 JWK Set: <c>{ "keys": [ { kty, use, kid, alg, n, e } ] }</c>.</summary>
public sealed record JwksDocument([property: JsonPropertyName("keys")] IReadOnlyList<PublicJwk> Keys);
