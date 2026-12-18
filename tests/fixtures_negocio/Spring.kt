package banco

import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import com.auth0.jwt.algorithms.Algorithm

@RestController
class CuentaController(private val repo: CuentaRepository, private val ordenes: OrdenRepository) {

    // authz ausente
    @DeleteMapping("/cuentas/{id}")  // ESPERA omega-negocio-kt-authz-ausente
    fun borrar(@PathVariable id: Long) {
        repo.deleteById(id)  // ESPERA omega-negocio-kt-idor
    }

    // permitAll sensible
    @PreAuthorize("permitAll()")  // ESPERA omega-negocio-kt-permitall-sensible
    @PostMapping("/transferencias")
    fun transferir(@RequestBody t: Transferencia): Transferencia = t

    // IDOR
    @GetMapping("/cuentas/{id}")
    @PreAuthorize("hasRole('CLIENTE')")
    fun ver(@PathVariable id: Long): Cuenta {
        return repo.findById(id).get()  // ESPERA omega-negocio-kt-idor
    }

    // mass assignment
    @PostMapping("/usuarios")
    @PreAuthorize("hasRole('ADMIN')")
    fun alta(@RequestBody usuario: Usuario): Usuario = usuario  // ESPERA omega-negocio-kt-mass-assignment

    // precio del cliente
    @GetMapping("/cotizar")
    @PreAuthorize("hasRole('CLIENTE')")
    fun cotizar(@RequestParam precio: BigDecimal): BigDecimal = precio  // ESPERA omega-negocio-kt-precio-cliente

    @PostMapping("/ordenes")
    @PreAuthorize("hasRole('CLIENTE')")
    fun orden(@RequestBody dto: OrdenDto): Orden {
        val o = Orden()
        o.total = dto.total  // ESPERA omega-negocio-kt-precio-cliente-cuerpo
        return ordenes.save(o)
    }

    // carrera
    @PostMapping("/retirar")
    @PreAuthorize("hasRole('CLIENTE')")
    fun retirar(principal: Principal, monto: BigDecimal) {
        val c = repo.findByUsuario(principal.name)
        if (c.saldo >= monto) {  // ESPERA omega-negocio-kt-carrera
            c.saldo = c.saldo - monto
            repo.save(c)
        }
    }

    // salto de estado
    @PostMapping("/ordenes/{id}/estado")
    @PreAuthorize("hasRole('CLIENTE')")
    fun estado(principal: Principal, @RequestBody dto: EstadoDto) {
        val o = ordenes.findByDuenio(principal.name)
        o.estado = dto.estado  // ESPERA omega-negocio-kt-salto-estado
        ordenes.save(o)
    }

    // JWT
    fun tokens() {
        val a = Algorithm.none()  // ESPERA omega-negocio-kt-jwt-alg-none
        val b = Algorithm.HMAC256("secreto-fijo-1234")  // ESPERA omega-negocio-kt-jwt-secreto-fijo
        val c = Jwts.builder().signWith(SignatureAlgorithm.HS256, "secreto-fijo-1234")  // ESPERA omega-negocio-kt-jwt-secreto-fijo
    }
}

// --- SEGURO
@RestController
class SeguroController(private val repo: CuentaRepository) {

    @DeleteMapping("/seguro/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    fun borrar(@PathVariable id: Long, principal: Principal) {
        repo.deleteById(id)
    }

    @GetMapping("/mis/{id}")
    @PreAuthorize("hasRole('CLIENTE')")
    fun ver(@PathVariable id: Long, principal: Principal): Cuenta {
        return repo.findById(id).get()
    }

    @PostMapping("/usuarios2")
    @PreAuthorize("hasRole('ADMIN')")
    fun alta(@RequestBody dto: AltaDto): Usuario = Usuario(dto.nombre, dto.email)

    @PostMapping("/ordenes2")
    @PreAuthorize("hasRole('CLIENTE')")
    fun orden(@RequestBody dto: OrdenSegura): Orden {
        val p = productos.findById(dto.productoId).get()
        return Orden(p.id, p.precio)
    }

    @Transactional
    @PostMapping("/retirar2")
    @PreAuthorize("hasRole('CLIENTE')")
    fun retirar(principal: Principal, monto: BigDecimal) {
        val c = repo.findByUsuario(principal.name)
        if (c.saldo >= monto) {
            c.saldo = c.saldo - monto
            repo.save(c)
        }
    }

    @PostMapping("/ordenes/{id}/pagar")
    @PreAuthorize("hasRole('CLIENTE')")
    fun pagar(principal: Principal, @RequestBody dto: EstadoDto) {
        val o = ordenes.findByDuenio(principal.name)
        if (o.estado != "CREADA") throw IllegalStateException()
        o.estado = dto.estado
        ordenes.save(o)
    }

    fun tokens() {
        val a = Algorithm.HMAC256(System.getenv("JWT_SECRET"))
    }
}
