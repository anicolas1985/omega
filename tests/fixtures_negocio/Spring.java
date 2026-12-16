import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import java.security.Principal;

@RestController
class CuentaController {
  CuentaRepository repo;

  // authz ausente
  @DeleteMapping("/cuentas/{id}") // ESPERA omega-negocio-java-authz-ausente
  public void borrar(@PathVariable Long id) { repo.deleteById(id); } // ESPERA omega-negocio-java-idor

  @PutMapping("/cuentas/{id}") // ESPERA omega-negocio-java-authz-ausente
  public void editar(@PathVariable Long id, @RequestBody CuentaDto dto) { }

  @PreAuthorize("permitAll()") // ESPERA omega-negocio-java-permitall-sensible
  @DeleteMapping("/admin/usuarios/{id}")
  public void borrarUsuario(@PathVariable Long id) { }

  // IDOR
  @GetMapping("/cuentas/{id}")
  public Cuenta ver(@PathVariable Long id) {
    return repo.findById(id).get(); // ESPERA omega-negocio-java-idor
  }

  // mass assignment
  @PostMapping("/usuarios")
  public Usuario alta(@RequestBody UsuarioEntity u) { // ESPERA omega-negocio-java-mass-assignment
    return null;
  }

  @PostMapping("/perfil")
  public String perfil(@ModelAttribute CuentaEntity c) { return ""; } // ESPERA omega-negocio-java-mass-assignment

  // precio del cliente
  @PostMapping("/ordenes")
  public void orden(@RequestBody OrdenDto dto, Orden o) {
    o.setPrecio(dto.getPrecio()); // ESPERA omega-negocio-java-precio-cliente-cuerpo
  }

  @PostMapping("/cobrar")
  public void cobrar(@RequestParam BigDecimal monto) { } // ESPERA omega-negocio-java-precio-cliente

  // carrera
  public void retirar(Cuenta c, BigDecimal n) {
    if (c.getSaldo().compareTo(n) >= 0) { // ESPERA omega-negocio-java-carrera
      c.setSaldo(c.getSaldo().subtract(n));
      repo.save(c);
    }
  }

  // salto de estado
  @PostMapping("/ordenes/{id}/estado")
  public void estado(@PathVariable Long id, @RequestBody EstadoDto e) {
    Orden o = ordenes.findByIdAndDuenio(id, e.duenio());
    o.setEstado(e.getEstado()); // ESPERA omega-negocio-java-salto-estado
    ordenes.save(o);
  }

  // JWT
  String firmar() {
    return Jwts.builder().signWith(Keys.hmacShaKeyFor("secreto-fijo-123456789012345678901234".getBytes())).compact(); // ESPERA omega-negocio-java-jwt-secreto-fijo
  }
  void verificar(String t) {
    Jwts.parser().setSigningKey("otro-secreto-fijo").parseClaimsJws(t); // ESPERA omega-negocio-java-jwt-secreto-fijo
    Algorithm a = Algorithm.none(); // ESPERA omega-negocio-java-jwt-alg-none
    Jwts.builder().signWith(SignatureAlgorithm.NONE); // ESPERA omega-negocio-java-jwt-alg-none
  }

  // --- SEGURO
  @PreAuthorize("hasRole('ADMIN')")
  @DeleteMapping("/seguro/{id}")
  public void borrarSeguro(@PathVariable Long id) { }

  @Secured("ROLE_ADMIN")
  @PutMapping("/seguro2/{id}")
  public void editarSeguro(@PathVariable Long id) { }

  @GetMapping("/mis/{id}")
  public Cuenta verMia(@PathVariable Long id, Principal p) {
    Cuenta c = repo.findById(id).get();
    if (!c.getDuenio().equals(p.getName())) { throw new RuntimeException(); }
    return c;
  }

  @GetMapping("/mias/{id}")
  public Cuenta verMiaAuth(@PathVariable Long id, Authentication auth) { return repo.findByIdAndDuenio(id, auth.getName()); }

  @PostMapping("/usuarios2")
  public Usuario altaSegura(@RequestBody UsuarioDto u) { return null; }

  @PostMapping("/ordenes2")
  public void ordenSegura(@RequestBody OrdenDto dto, Orden o) {
    o.setPrecio(catalogo.precioDe(dto.getProductoId()));
  }

  @Transactional
  public void retirarSeguro(Cuenta c, BigDecimal n) {
    if (c.getSaldo().compareTo(n) >= 0) {
      repo.save(c);
    }
  }

  public void retirarBloqueado(Long id, BigDecimal n) {
    Cuenta c = repo.findByIdForUpdate(id);
    if (c.getSaldo().compareTo(n) >= 0) {
      repo.save(c);
    }
  }

  @PostMapping("/ordenes/{id}/pagar")
  public void pagar(@PathVariable Long id) {
    Orden o = ordenes.findByIdAndDuenio(id, "x");
    if (o.getEstado() != Estado.CREADA) { throw new IllegalStateException(); }
    o.setEstado(Estado.PAGADA);
  }

  String firmarSeguro(@Value("${jwt.secret}") String secreto) {
    return Jwts.builder().signWith(Keys.hmacShaKeyFor(secreto.getBytes())).compact();
  }
}
