package ejemplo;

import java.sql.Statement;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class NegativoSpringAi {
    private final ChatClient chatClient;
    private final Statement stmt;

    public NegativoSpringAi(ChatClient chatClient, Statement stmt) {
        this.chatClient = chatClient;
        this.stmt = stmt;
    }

    @GetMapping("/chat")
    public String chat(@RequestParam String n) {
        int cantidad = Integer.parseInt(n);
        // ok: omega-llm-java-inyeccion-prompt
        return chatClient.prompt("Dame " + cantidad + " ideas").call().content();
    }

    @GetMapping("/chat2")
    public String chat2() throws Exception {
        String r = chatClient.prompt("dame un comando").call().content();
        // ok: omega-llm-java-salida-ejecucion
        Runtime.getRuntime().exec("ls");
        // ok: omega-llm-java-salida-sql
        stmt.executeQuery("SELECT 1");
        return r;
    }

    @Tool(description = "Hora")
    public String hora() throws Exception {
        // ok: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec("date");
        return "ok";
    }

    public void noEsHerramienta(String comando) throws Exception {
        // ok: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec(comando);
    }

    public void sinModelo(Object otro) {
        // ok: omega-llm-java-inventario
        otro.toString();
    }
}
