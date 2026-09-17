using System.Security.Cryptography.X509Certificates;
using AuthHoc.Abstractions;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthHoc.Authentication;

/// <summary>
/// <c>Mode=Kestrel</c>: shapes the framework certificate scheme to trust only the <see cref="TrustStore"/> and
/// hands validated certificates to <see cref="CertificateSignIn"/>.
/// </summary>
public sealed class KestrelCertificateSchemeConfigurator(TrustStore trustStore, CertificateOptions certificate, TimeProvider time)
    : IConfigureNamedOptions<CertificateAuthenticationOptions>
{
    public void Configure(string? name, CertificateAuthenticationOptions options)
    {
        if (name != AuthHocSchemes.Certificate)
            return;

        options.TimeProvider = time;
        options.AllowedCertificateTypes = CertificateTypes.All;
        options.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
        options.CustomTrustStore = trustStore.Certificates;
        options.RevocationMode = certificate.CheckRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        options.Events = new CertificateAuthenticationEvents { OnCertificateValidated = OnCertificateValidated };
    }

    public void Configure(CertificateAuthenticationOptions options) => Configure(Options.DefaultName, options);

    private static async Task OnCertificateValidated(CertificateValidatedContext context)
    {
        var services = context.HttpContext.RequestServices;

        var validation = services.GetRequiredService<CertificateValidator>().Validate(context.ClientCertificate);
        if (!validation.IsValid)
        {
            context.Fail(validation.Failure ?? "certificate chain invalid");
            return;
        }

        var identity = CertificateIdentity.FromCertificate(context.ClientCertificate);
        var result = await services.GetRequiredService<CertificateSignIn>()
            .SignInAsync(context.HttpContext, identity, context.HttpContext.RequestAborted);
        if (result.Principal is null)
        {
            context.Fail(result.Failure ?? "sign-in failed");
            return;
        }

        context.Principal = result.Principal;
        context.Success();
    }
}
