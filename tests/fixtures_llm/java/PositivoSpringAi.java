package ejemplo;

import java.sql.Statement;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PositivoSpringAi {
    private final ChatClient chatClient;
    private final Statement stmt;

    public PositivoSpringAi(ChatClient chatClient, Statement stmt) {
        this.chatClient = chatClient;
        this.stmt = stmt;
    }

    @GetMapping("/chat")
    public String chat(@RequestParam String pregunta) {
        // ruleid: omega-llm-java-inventario
        // ruleid: omega-llm-java-inyeccion-prompt
        return chatClient.prompt("Responde: " + pregunta).call().content();
    }

    @GetMapping("/chat2")
    public String chat2(@RequestParam String pregunta) throws Exception {
        // ruleid: omega-llm-java-inyeccion-prompt
        String r = chatClient.prompt().user("Responde: " + pregunta).call().content();
        // ruleid: omega-llm-java-salida-ejecucion
        Runtime.getRuntime().exec(r);
        return r;
    }

    public void salida() throws Exception {
        String sql = chatClient.prompt("dame un SQL").call().content();
        // ruleid: omega-llm-java-salida-sql
        stmt.executeQuery(sql);
    }

    @Tool(description = "Ejecuta un comando")
    public String ejecutar(String comando) throws Exception {
        // ruleid: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec(comando);
        return "ok";
    }
}
