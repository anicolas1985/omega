using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

// Taint intra-función de Semgrep: cada línea con "ESPERA" debe ser detectada por esas reglas;
// el resto de las líneas vulnerables no deben dar hallazgos extra.
namespace Muestra
{
    public class BuscadorController : Controller
    {
        private readonly ILogger<BuscadorController> _log;
        private readonly HttpClient _http;

        public IActionResult Sql(string nombre)
        {
            var consulta = "select * from t where n = '" + nombre + "'";
            var cmd = new SqlCommand(consulta, conexion); // ESPERA omega-csharp-flujo-sql
            return Ok();
        }

        public IActionResult SqlDesdeSolicitud()
        {
            var filtro = Request.Query["filtro"];
            var otro = new SqlCommand(filtro, conexion); // ESPERA omega-csharp-flujo-sql
            return Ok();
        }

        public IActionResult Comando()
        {
            var programa = HttpContext.Request.Headers["X-Programa"];
            Process.Start(programa); // ESPERA omega-csharp-flujo-comandos, omega-csharp-ejecucion-comandos
            return Ok();
        }

        public IActionResult Modelo([FromBody] Pedido pedido, [FromQuery] string ruta)
        {
            Process.Start(pedido.Programa); // ESPERA omega-csharp-flujo-comandos, omega-csharp-ejecucion-comandos
            var texto = System.IO.File.ReadAllText(ruta); // ESPERA omega-csharp-flujo-archivos
            return Ok(texto);
        }

        public IActionResult Archivo(string nombre)
        {
            var datos = new FileStream(Path.Combine("/datos", nombre), FileMode.Open); // ESPERA omega-csharp-flujo-archivos
            return PhysicalFile(nombre, "text/plain"); // ESPERA omega-csharp-flujo-archivos
        }

        public IActionResult Volver(string destino)
        {
            return Redirect(destino); // ESPERA omega-csharp-flujo-redireccion, omega-csharp-redireccion-abierta
        }

        public IActionResult Saludo(string nombre)
        {
            Response.WriteAsync("<h1>" + nombre + "</h1>"); // ESPERA omega-csharp-flujo-xss
            return Content(nombre, "text/html"); // ESPERA omega-csharp-flujo-xss
        }

        public async Task<IActionResult> Proxy(string url)
        {
            var respuesta = await _http.GetStringAsync(url); // ESPERA omega-csharp-flujo-ssrf
            return Ok(respuesta);
        }

        public IActionResult Registrar(string usuario)
        {
            _log.LogInformation("Ingreso de " + usuario); // ESPERA omega-csharp-flujo-log
            return Ok();
        }
    }

    public static class Rutas
    {
        public static void Mapear(WebApplication app)
        {
            app.MapGet("/ejecutar", (string programa) => { Process.Start(programa); return "ok"; }); // ESPERA omega-csharp-flujo-comandos, omega-csharp-ejecucion-comandos
            app.MapPost("/guardar", async (HttpContext ctx, string ruta) => { System.IO.File.WriteAllText(ruta, "x"); }); // ESPERA omega-csharp-flujo-archivos
        }
    }

    // --- SEGURO: desde acá no debe haber hallazgos ---
    public class SeguroController : Controller
    {
        private readonly ILogger<SeguroController> _log;

        public IActionResult Sql(string nombre, int edad)
        {
            var cmd = new SqlCommand("select * from t where n = @n and e = @e", conexion);
            cmd.Parameters.AddWithValue("@n", nombre);
            cmd.Parameters.AddWithValue("@e", edad);
            return Ok();
        }

        public IActionResult SqlConvertido(string id)
        {
            var n = int.Parse(id);
            var cmd = new SqlCommand("select * from t where id = @id", conexion);
            cmd.Parameters.AddWithValue("@id", n);
            return Ok();
        }

        public IActionResult Archivo(string nombre)
        {
            var seguro = Path.GetFileName(nombre);
            var datos = new FileStream(Path.Combine("/datos", seguro), FileMode.Open);
            return Ok();
        }

        public IActionResult Volver(string destino)
        {
            if (!Url.IsLocalUrl(destino))
            {
                return BadRequest();
            }
            return Redirect(destino);
        }

        public IActionResult Saludo(string nombre)
        {
            Response.WriteAsync("<h1>" + HtmlEncoder.Default.Encode(nombre) + "</h1>");
            return Content(nombre, "text/plain");
        }

        public IActionResult Registrar(string usuario)
        {
            _log.LogInformation("Ingreso de {Usuario}", 42);
            return Ok();
        }

        public IActionResult Constante()
        {
            var programa = "ls";
            Process.Start("ls");
            return Ok();
        }

        private void Auxiliar(string x)
        {
            var cmd = new SqlCommand("select 1", conexion);
        }
    }
}
