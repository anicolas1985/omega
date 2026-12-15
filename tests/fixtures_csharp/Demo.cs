using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Xml;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

// Cada línea con "ESPERA" debe ser detectada por esas reglas; el resto del archivo no debe dar hallazgos.
namespace Muestra
{
    public class Servicio
    {
        private string password = "Sup3rSecreto!"; // ESPERA omega-csharp-credencial-escrita
        private string conexion = "Server=db;Database=app;User Id=sa;Password=Sup3rSecreto;"; // ESPERA omega-csharp-cadena-conexion-con-clave

        public void Sql(string id, SqlConnection c)
        {
            var a = new SqlCommand("select * from t where id = " + id, c); // ESPERA omega-csharp-sql-concatenado
            var b = new SqlCommand($"select * from t where id = {id}", c); // ESPERA omega-csharp-sql-concatenado
            a.CommandText = "delete from t where id = " + id; // ESPERA omega-csharp-sql-concatenado
            c.Query<int>("select " + id); // ESPERA omega-csharp-sql-dapper-armado
            ctx.Usuarios.FromSqlRaw($"select * from u where n = '{id}'"); // ESPERA omega-csharp-sql-concatenado
            ctx.Database.ExecuteSqlRaw("delete from u where n = '" + id + "'"); // ESPERA omega-csharp-sql-concatenado
        }

        public void Procesos(string programa)
        {
            Process.Start(programa); // ESPERA omega-csharp-ejecucion-comandos
            var info = new ProcessStartInfo(programa); // ESPERA omega-csharp-ejecucion-comandos
        }

        public void Deserializar()
        {
            var f = new BinaryFormatter(); // ESPERA omega-csharp-deserializacion-insegura
            var n = new NetDataContractSerializer(); // ESPERA omega-csharp-deserializacion-insegura
            var l = new LosFormatter(); // ESPERA omega-csharp-deserializacion-insegura
            var j = new JavaScriptSerializer(new SimpleTypeResolver()); // ESPERA omega-csharp-deserializacion-insegura
            var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto }; // ESPERA omega-csharp-typenamehandling
            s.TypeNameHandling = TypeNameHandling.All; // ESPERA omega-csharp-typenamehandling
        }

        public void Xml(XmlDocument doc)
        {
            doc.XmlResolver = new XmlUrlResolver(); // ESPERA omega-csharp-xxe
            var cfg = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // ESPERA omega-csharp-xxe
        }

        public void Cripto()
        {
            var h1 = MD5.Create(); // ESPERA omega-csharp-hash-debil
            var h2 = SHA1.Create(); // ESPERA omega-csharp-hash-debil
            var h3 = new SHA1CryptoServiceProvider(); // ESPERA omega-csharp-hash-debil
            var c1 = DES.Create(); // ESPERA omega-csharp-cifrado-debil
            var c2 = new TripleDESCryptoServiceProvider(); // ESPERA omega-csharp-cifrado-debil
            var c3 = RC2.Create(); // ESPERA omega-csharp-cifrado-debil
            var aes = Aes.Create();
            aes.Mode = CipherMode.ECB; // ESPERA omega-csharp-modo-ecb
        }

        public string GenerarToken()
        {
            var r = new Random(); // ESPERA omega-csharp-aleatorio-no-seguro
            return r.Next().ToString();
        }

        public string Leer(string nombre)
        {
            var a = File.ReadAllText("/datos/" + nombre); // ESPERA omega-csharp-ruta-concatenada
            var b = File.ReadAllText($"/datos/{nombre}"); // ESPERA omega-csharp-ruta-concatenada
            return a + b;
        }

        public void Tls()
        {
            var h = new HttpClientHandler();
            h.ServerCertificateCustomValidationCallback = (m, cert, chain, err) => true; // ESPERA omega-csharp-tls-validacion-desactivada
            ServicePointManager.ServerCertificateValidationCallback += (s, cert, chain, err) => true; // ESPERA omega-csharp-tls-validacion-desactivada
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; // ESPERA omega-csharp-tls-validacion-desactivada
            var otro = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; // ESPERA omega-csharp-tls-validacion-desactivada
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11; // ESPERA omega-csharp-protocolo-tls-obsoleto
        }

        public void Cookies(HttpResponse respuesta)
        {
            var o1 = new CookieOptions { Secure = false }; // ESPERA omega-csharp-cookie-sin-secure
            var o2 = new CookieOptions { HttpOnly = false }; // ESPERA omega-csharp-cookie-sin-httponly
            opciones.Cookie.SecurePolicy = CookieSecurePolicy.None; // ESPERA omega-csharp-cookie-sin-secure
        }

        public void Jwt(TokenValidationParameters p)
        {
            var a = new TokenValidationParameters { ValidateIssuer = false, ValidateAudience = false }; // ESPERA omega-csharp-jwt-validacion-deshabilitada
            p.ValidateLifetime = false; // ESPERA omega-csharp-jwt-validacion-deshabilitada
            options.RequireHttpsMetadata = false; // ESPERA omega-csharp-https-metadata-deshabilitado
        }

        public void Cors(CorsPolicyBuilder b)
        {
            b.AllowAnyOrigin().AllowAnyMethod().AllowCredentials(); // ESPERA omega-csharp-cors-abierto-con-credenciales
            b.SetIsOriginAllowed(_ => true).AllowCredentials(); // ESPERA omega-csharp-cors-abierto-con-credenciales
        }

        public void Varios(IApplicationBuilder app, string filtro, DirectorySearcher s)
        {
            app.UseDeveloperExceptionPage(); // ESPERA omega-csharp-pagina-errores-desarrollo
            s.Filter = "(cn=" + filtro + ")"; // ESPERA omega-csharp-ldap-concatenado
            var html = Html.Raw(filtro); // ESPERA omega-csharp-html-raw
        }
    }

    public class CuentaController : Controller
    {
        [HttpPost] // ESPERA omega-csharp-csrf-sin-antiforgery
        public IActionResult Cambiar(string clave)
        {
            return Ok();
        }

        public IActionResult Volver(string destino)
        {
            return Redirect(destino); // ESPERA omega-csharp-redireccion-abierta, omega-csharp-flujo-redireccion
        }

        [ValidateInput(false)] // ESPERA omega-csharp-validacion-entrada-deshabilitada
        public IActionResult Pagina()
        {
            return View();
        }
    }

    // --- SEGURO: desde acá no debe haber hallazgos ---
    public class Seguro
    {
        private readonly string clave = Environment.GetEnvironmentVariable("CLAVE");
        private string password = "";
        private string conexion = "Server=db;Database=app;Integrated Security=true;";

        public void Sql(string id, SqlConnection c)
        {
            var a = new SqlCommand("select * from t where id = @id", c);
            a.Parameters.AddWithValue("@id", id);
            c.Query<int>("select * from t where id = @id", new { id });
            ctx.Usuarios.FromSqlInterpolated($"select * from u where n = {id}");
            ctx.Database.ExecuteSqlRaw("delete from u where n = {0}", id);
        }

        public void Procesos()
        {
            Process.Start("notepad.exe");
        }

        public void Cripto()
        {
            var h = SHA256.Create();
            var c = Aes.Create();
            c.Mode = CipherMode.CBC;
            var bytes = RandomNumberGenerator.GetBytes(32);
            var r = new Random(42);
        }

        public string Leer(string nombre)
        {
            return File.ReadAllText(Path.Combine("/datos", Path.GetFileName(nombre)));
        }

        public void Tls()
        {
            var h = new HttpClientHandler();
            h.ServerCertificateCustomValidationCallback = (m, cert, chain, err) => err == SslPolicyErrors.None;
            var o = new CookieOptions { Secure = true, HttpOnly = true };
            var p = new TokenValidationParameters { ValidateIssuer = true, ValidateAudience = true };
            options.RequireHttpsMetadata = true;
        }

        public void Cors(CorsPolicyBuilder b)
        {
            b.WithOrigins("https://app.ejemplo.com").AllowCredentials();
            b.AllowAnyOrigin().AllowAnyMethod();
        }

        public void Dev(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }
            var vacio = Html.Raw("<br/>");
        }
    }

    public class SeguroController : Controller
    {
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Cambiar(string clave)
        {
            return Ok();
        }

        [HttpGet]
        public IActionResult Ver(string id)
        {
            return View();
        }

        public IActionResult Volver(string destino)
        {
            if (Url.IsLocalUrl(destino))
            {
                return Redirect(destino);
            }
            return LocalRedirect("/");
        }

        public IActionResult Inicio()
        {
            return Redirect("/inicio");
        }
    }

    [ApiController]
    public class ApiSeguraController : ControllerBase
    {
        [HttpPost]
        public IActionResult Crear(string nombre)
        {
            return Ok();
        }
    }

    [AutoValidateAntiforgeryToken]
    public class AutoController : Controller
    {
        [HttpPost]
        public IActionResult Guardar(string nombre)
        {
            return Ok();
        }
    }
}
