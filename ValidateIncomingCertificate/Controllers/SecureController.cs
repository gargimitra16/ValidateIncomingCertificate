using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace ValidateIncomingCertificate.Controllers;

[ApiController]
[Route("[controller]")]
public class SecureController : ControllerBase
{
    [Authorize(AuthenticationSchemes = "HeaderCert")]
    [HttpGet("whoami")]
    public IActionResult WhoAmI()
    {
        var name = User.Identity?.Name ?? "anonymous";
        var thumbprint = User.FindFirst("Thumbprint")?.Value ?? "none";
        return Ok(new { name, thumbprint });
    }
}
