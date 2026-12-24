using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Mvc;
using Microsoft.SemanticKernel;
using Microsoft.SemanticKernel.ChatCompletion;

public class NegativoController : ControllerBase
{
    private readonly Kernel _kernel;
    private readonly IChatCompletionService _chat;

    public NegativoController(Kernel kernel, IChatCompletionService chat)
    {
        _kernel = kernel;
        _chat = chat;
    }

    [HttpGet("chat")]
    public async Task<string> Chat([FromQuery] string n)
    {
        var cantidad = int.Parse(n);
        // ok: omega-llm-csharp-inyeccion-prompt
        var r = await _kernel.InvokePromptAsync("Dame " + cantidad + " ideas");
        return r.ToString();
    }

    [HttpGet("salida")]
    public async Task Salida()
    {
        var c = (await _chat.GetChatMessageContentAsync("dame un comando")).Content;
        // ok: omega-llm-csharp-salida-ejecucion
        Process.Start("ls");
        // ok: omega-llm-csharp-salida-sql
        var cmd = new SqlCommand("SELECT 1");
    }

    [KernelFunction]
    public string Hora()
    {
        // ok: omega-llm-csharp-herramienta-peligrosa
        Process.Start("date");
        return "ok";
    }

    public string NoEsHerramienta(string comando)
    {
        // ok: omega-llm-csharp-herramienta-peligrosa
        Process.Start(comando);
        return "ok";
    }

    public void SinModelo(object otro)
    {
        // ok: omega-llm-csharp-inventario
        otro.ToString();
    }

    [HttpGet("saneado")]
    public async Task Saneado()
    {
        var c = (await _chat.GetChatMessageContentAsync("dame un numero")).Content;
        // ok: omega-llm-csharp-salida-sql
        var cmd = new SqlCommand("SELECT * FROM t WHERE n = " + int.Parse(c));
        // ok: omega-llm-csharp-salida-sql
        var cmd2 = new SqlCommand("SELECT * FROM t WHERE n = " + long.Parse(c));
    }

    [KernelFunction]
    public void Constantes()
    {
        // ok: omega-llm-csharp-herramienta-peligrosa
        var cmd = new SqlCommand("SELECT 1", null);
        // ok: omega-llm-csharp-herramienta-peligrosa
        cmd.CommandText = "SELECT 2";
        // ok: omega-llm-csharp-herramienta-peligrosa
        File.ReadAllText("config.txt");
    }
}
