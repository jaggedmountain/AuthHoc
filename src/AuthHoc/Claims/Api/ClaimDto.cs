using AuthHoc.Domain;

namespace AuthHoc.Claims.Api;

/// <summary>Wire shape of a claim on the Claims API: <c>{ "type": "...", "value": "..." }</c>.</summary>
public sealed record ClaimDto(string Type, string Value)
{
    /// <summary>Matches the column limits in <c>UserClaimConfiguration</c>.</summary>
    public const int MaxTypeLength = 256;
    public const int MaxValueLength = 2048;

    public static ClaimDto From(UserClaim claim) => new(claim.Type, claim.Value);

    public (string Type, string Value) ToPair() => (Type, Value);

    /// <summary>
    /// Validates a request body. Returns <c>null</c> when valid, otherwise a field → messages map suitable
    /// for <c>Results.ValidationProblem</c>. A <c>null</c> body is invalid; an empty array is valid.
    /// </summary>
    public static Dictionary<string, string[]>? Validate(IReadOnlyList<ClaimDto>? body)
    {
        if (body is null)
            return new() { [""] = ["A JSON array of { type, value } is required."] };

        var errors = new Dictionary<string, string[]>();
        for (var i = 0; i < body.Count; i++)
        {
            var dto = body[i];
            if (dto is null)
            {
                errors[$"[{i}]"] = ["Claim must be an object with type and value."];
                continue;
            }

            if (string.IsNullOrWhiteSpace(dto.Type))
                errors[$"[{i}].type"] = ["Type is required."];
            else if (dto.Type.Length > MaxTypeLength)
                errors[$"[{i}].type"] = [$"Type must be at most {MaxTypeLength} characters."];

            if (string.IsNullOrWhiteSpace(dto.Value))
                errors[$"[{i}].value"] = ["Value is required."];
            else if (dto.Value.Length > MaxValueLength)
                errors[$"[{i}].value"] = [$"Value must be at most {MaxValueLength} characters."];
        }

        return errors.Count == 0 ? null : errors;
    }
}
