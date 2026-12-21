using Microsoft.AspNetCore.Mvc;

public class EcoController : ControllerBase
{
    [HttpGet("/eco")]
    public IActionResult Eco([FromQuery] string q) {
        return Content(q, "text/html");
    }
}
