# ValidateIncomingCertificate

This project contains a custom ASP.NET Core authentication handler (`HeaderCertificateAuthHandler`) that validates client certificates passed via the `X-ARR-ClientCert` HTTP header. The handler checks the certificate chain, validates against a trusted issuer, and extracts claims for authentication.

## Structure
- `Authentication/HeaderCertificateAuthHandler.cs`: Contains the authentication handler implementation.

## Usage
Integrate the handler into your ASP.NET Core pipeline and configure authentication as needed.

---

*Replace this README with project-specific setup and usage instructions as you build out the application.*
