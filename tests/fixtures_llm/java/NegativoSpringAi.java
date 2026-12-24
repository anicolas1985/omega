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

    @GetMapping("/chat3")
    public String chat3() throws Exception {
        String r = chatClient.prompt("dame un numero").call().content();
        // ok: omega-llm-java-salida-sql
        stmt.executeQuery("SELECT * FROM t WHERE n = " + Integer.parseInt(r));
        // ok: omega-llm-java-salida-sql
        stmt.executeQuery("SELECT * FROM t WHERE n = " + Long.parseLong(r));
        return r;
    }

    @Tool(description = "Constantes")
    public void constantes() throws Exception {
        // ok: omega-llm-java-herramienta-peligrosa
        stmt.executeQuery("SELECT 1");
        // ok: omega-llm-java-herramienta-peligrosa
        stmt.executeUpdate("DELETE FROM cache");
        // ok: omega-llm-java-herramienta-peligrosa
        stmt.execute("select 1");
        // ok: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec(new String[]{"ls", "-l"});
        // ok: omega-llm-java-herramienta-peligrosa
        new ProcessBuilder("ls").start();
        // ok: omega-llm-java-herramienta-peligrosa
        new ProcessBuilder("ls", "-l").start();
        // ok: omega-llm-java-herramienta-peligrosa
        new ProcessBuilder("sh", "-c", "date").start();
        // ok: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec(new String[]{"ls"});
        // ok: omega-llm-java-herramienta-peligrosa
        Runtime.getRuntime().exec(new String[]{"sh", "-c", "date"});
    }
}
