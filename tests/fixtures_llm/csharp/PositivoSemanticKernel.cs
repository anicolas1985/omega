using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Mvc;
using Microsoft.SemanticKernel;
using Microsoft.SemanticKernel.ChatCompletion;

public class PositivoController : ControllerBase
{
    private readonly Kernel _kernel;
    private readonly IChatCompletionService _chat;

    public PositivoController(Kernel kernel, IChatCompletionService chat)
    {
        _kernel = kernel;
        _chat = chat;
    }

    [HttpGet("chat")]
    public async Task<string> Chat([FromQuery] string pregunta)
    {
        // ruleid: omega-llm-csharp-inventario
        // ruleid: omega-llm-csharp-inyeccion-prompt
        var r = await _kernel.InvokePromptAsync("Responde: " + pregunta);
        return r.ToString();
    }

    [HttpGet("salida")]
    public async Task Salida()
    {
        var c = (await _chat.GetChatMessageContentAsync("dame un comando")).Content;
        // ruleid: omega-llm-csharp-salida-ejecucion
        Process.Start(c);
        // ruleid: omega-llm-csharp-salida-sql
        var cmd = new SqlCommand("SELECT * FROM t WHERE n = '" + c + "'");
    }

    [KernelFunction]
    public string Ejecutar(string comando)
    {
        // ruleid: omega-llm-csharp-herramienta-peligrosa
        Process.Start(comando);
        return "ok";
    }
}
