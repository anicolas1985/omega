package demo;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/pedidos")
public class PedidosController {

    // ruleid: omega-auth-java-controlador-sin-autorizacion
    @GetMapping
    public String listar() { return "ok"; }

    // ruleid: omega-auth-java-controlador-sin-autorizacion
    @PostMapping("/crear")
    public String crear(@RequestBody String cuerpo) { return cuerpo; }

    // ruleid: omega-auth-java-controlador-sin-autorizacion
    @DeleteMapping("/{id}")
    public void borrar(@PathVariable long id) { }
}
