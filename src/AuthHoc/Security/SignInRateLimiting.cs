using System.Globalization;
using System.Threading.RateLimiting;
using AuthHoc.Authentication;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthHoc.Security;

/// <summary>
/// Per-client-IP fixed-window limit on the form posts that check a guessable secret: password, TOTP code and device
/// user code. Pages opt in with <c>[EnableRateLimiting(SignInRateLimiting.Policy)]</c>.
/// </summary>
/// <remarks>
/// The token endpoint is deliberately not limited: everything it checks is high-entropy (codes, refresh tokens,
/// client secrets), and a per-IP limit there would throttle legitimate confidential clients that redeem many grants
/// from one address. Each page path has its own counter, so a slow TOTP entry does not eat into the login budget.
/// </remarks>
public static class SignInRateLimiting
{
    public const string Policy = "authhoc.sign-in";

    public const string RejectedMessage = "Too many attempts from this address. Wait a minute and try again.";

    public static IServiceCollection AddSignInRateLimiting(this IServiceCollection services, RateLimitOptions options)
    {
        var window = TimeSpan.FromSeconds(Math.Max(1, options.WindowSeconds));

        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.OnRejected = async (context, ct) =>
            {
                context.HttpContext.Response.Headers.RetryAfter =
                    ((int)Math.Ceiling(window.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
                await context.HttpContext.Response.WriteAsync(RejectedMessage, ct);
            };

            o.AddPolicy(Policy, http =>
            {
                // Rendering the form is free; only a submission checks a secret.
                if (!options.Enabled || !HttpMethods.IsPost(http.Request.Method))
                    return RateLimitPartition.GetNoLimiter(string.Empty);

                var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter(
                    $"{ip}|{http.Request.Path}",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = Math.Max(1, options.PermitLimit),
                        Window = window,
                        QueueLimit = 0,
                    });
            });
        });

        return services;
    }
}
