namespace AuthHoc.Admin;

/// <summary>
/// The outcome of an admin action: the value, or field errors (keyed by request member, camelCase), or a conflict with
/// the current state, or nothing to act on. The Admin API turns these into 400, 409 and 404; the admin pages into form
/// errors. Shared by <see cref="AdminUsers"/>, <see cref="AdminClients"/> and <see cref="AdminResources"/>.
/// </summary>
public sealed record AdminResult<T>(
    T? Value,
    IReadOnlyDictionary<string, string[]>? Errors = null,
    string? Conflict = null,
    string? ConflictTitle = null,
    bool IsNotFound = false)
{
    public bool Succeeded => Errors is null && Conflict is null && !IsNotFound;

    public static AdminResult<T> Ok(T value) => new(value);
    public static AdminResult<T> Refused(string conflict, string? title = null) => new(default, null, conflict, title);
    public static AdminResult<T> NotFound() => new(default, IsNotFound: true);
    internal static AdminResult<T> Invalid(AdminValidation v) => new(default, v.Errors);
}

internal static class AdminResultHttp
{
    /// <summary>The Admin API's rendering of a result: <paramref name="ok"/> on success, else 404, 400 or 409.</summary>
    public static IResult Respond<T>(this AdminResult<T> result, Func<T, IResult> ok) =>
        result.IsNotFound ? TypedResults.NotFound()
        : result.Errors is { } errors ? TypedResults.ValidationProblem(errors)
        : result.Conflict is { } conflict
            ? TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: result.ConflictTitle ?? "Conflict", detail: conflict)
        : ok(result.Value!);
}
