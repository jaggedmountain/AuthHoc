namespace AuthHoc.Authentication;

/// <summary>Enforces <see cref="PasswordOptions"/> for seeding and admin password changes.</summary>
public sealed class PasswordPolicy(PasswordOptions options)
{
    /// <summary>Null when acceptable; otherwise a user-facing reason.</summary>
    public string? Validate(string? password)
    {
        if (string.IsNullOrEmpty(password))
            return "Password is required.";
        if (password.Length < options.MinLength)
            return $"Password must be at least {options.MinLength} characters.";
        return null;
    }

    public bool IsAcceptable(string? password) => Validate(password) is null;

    /// <exception cref="ArgumentException">When the password violates the policy.</exception>
    public void EnsureAcceptable(string? password, string paramName = "password")
    {
        if (Validate(password) is { } reason)
            throw new ArgumentException(reason, paramName);
    }
}
