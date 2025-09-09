namespace ValidateIncomingCertificate;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;

public class HeaderCertificateAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{

#pragma warning disable CS0618 // 'SystemClock' is obsolete
    public HeaderCertificateAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : base(options, logger, encoder, new SystemClock()) { }
#pragma warning restore CS0618

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        const string headerName = "X-ARR-ClientCert";

        if (!Request.Headers.TryGetValue(headerName, out var certHeader) || string.IsNullOrWhiteSpace(certHeader))
        {
            return Task.FromResult(AuthenticateResult.Fail("Client certificate header missing"));
        }

        try
        {
            var certBytes = Convert.FromBase64String(certHeader);
            var clientCert = new X509Certificate2(certBytes);

            // 🔍 Build chain manually
            var chain = new X509Chain();
            chain.ChainPolicy = new X509ChainPolicy
            {
                RevocationMode = X509RevocationMode.NoCheck, // 🚫 Skip CRL/OCSP
               // RevocationFlag = X509RevocationFlag.ExcludeRoot,
                VerificationFlags = X509VerificationFlags.NoFlag,
                TrustMode = X509ChainTrustMode.System,
                ApplicationPolicy = { new Oid("1.3.6.1.5.5.7.3.2") } // Optional: Client Auth EKU
            };

            // ✅ Validate against installed root CA
            bool isValid = chain.Build(clientCert);

            if (!isValid)
            {
                var errors = string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()));
                return Task.FromResult(AuthenticateResult.Fail($"Certificate chain invalid: {errors}"));
            }

            // 🧾 Optional: Check issuer or thumbprint
            var trustedIssuer = "CN=MyRootCA";
            if (!clientCert.Issuer.Contains(trustedIssuer))
            {
                return Task.FromResult(AuthenticateResult.Fail("Certificate not issued by trusted CA"));
            }

            var claims = new[]
            {
            new Claim(ClaimTypes.Name, clientCert.Subject),
            new Claim("Thumbprint", clientCert.Thumbprint)
        };

            var identity = new ClaimsIdentity(claims, Scheme.Name);
            var principal = new ClaimsPrincipal(identity);
            var ticket = new AuthenticationTicket(principal, Scheme.Name);

            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
        catch (Exception ex)
        {
            return Task.FromResult(AuthenticateResult.Fail($"Certificate parsing failed: {ex.Message}"));
        }
    }

}
