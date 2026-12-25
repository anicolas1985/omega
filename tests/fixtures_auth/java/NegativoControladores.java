package demo;

import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@PreAuthorize("isAuthenticated()")
@RequestMapping("/api/clientes")
public class ClientesController {

    // ok: omega-auth-java-controlador-sin-autorizacion
    @GetMapping
    public String listar() { return "ok"; }
}

@RestController
@RequestMapping("/api/reportes")
class ReportesController {

    // ok: omega-auth-java-controlador-sin-autorizacion
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping
    public String listar() { return "ok"; }

    // ok: omega-auth-java-controlador-sin-autorizacion
    @Secured("ROLE_ADMIN")
    @PostMapping
    public String crear() { return "ok"; }

    // ok: omega-auth-java-controlador-sin-autorizacion
    @RolesAllowed("ADMIN")
    @PutMapping("/{id}")
    public String editar() { return "ok"; }

    // ok: omega-auth-java-controlador-sin-autorizacion
    private String ayuda() { return "no es un endpoint"; }
}
