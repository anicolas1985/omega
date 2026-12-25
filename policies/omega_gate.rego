# Gate de políticas de OMEGA (especificación v1, §6). Se evalúa con OPA contra:
#   - manifest.run.json de una corrida (input.kind == "run")
#   - la configuración de una prueba curl antes de ejecutarla (input.kind == "probe")
# Cada elemento de `deny` es un motivo de rechazo. Con al menos uno, el gate sale con código 2.
package omega.gate

import rego.v1

severidades := ["critica", "alta", "media", "baja"]

# Un hallazgo que el motor no pudo clasificar (`indeterminada`), con otra escritura desconocida o sin severidad
# cuenta como "media" para el umbral: es preferible bloquear algo sin clasificar que aprobarlo en silencio.
indeterminada_equivale_a := "media"

# Escrituras aceptadas (en minúsculas) de cada severidad. "informativa" queda por debajo de "baja" y nunca bloquea.
alias_severidad := {
	"critica": "critica", "crítica": "critica", "critical": "critica",
	"alta": "alta", "high": "alta",
	"media": "media", "medium": "media",
	"baja": "baja", "low": "baja",
	"informativa": "informativa", "info": "informativa",
}

# Tipos de fuente git de la especificación v1 (§2A); la lista vigente está en omega/web/git_source.py.
tipos_git := {"git", "github", "gitlab", "bitbucket", "azure-devops-git"}

timeout_max_s := 10

cidrs_bloqueados := [
	"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
	"0.0.0.0/8", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
	"192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
]

# Únicas redes que un destino declarado en OMEGA_DESTINOS_INTERNOS (input.internal_hosts) puede usar. Loopback,
# link-local y metadata (169.254.0.0/16), CGNAT, multicast y el resto de cidrs_bloqueados no se exceptúan nunca.
cidrs_privados_declarables := ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

cabeceras_sensibles := {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "private-token"}

# Patrones de secretos en claro (tokens de GitHub, GitLab, AWS, Slack y claves privadas).
patrones_secreto := [
	`gh[pousr]_[A-Za-z0-9]{36,}`, `github_pat_[A-Za-z0-9_]{60,}`, `glpat-[A-Za-z0-9_-]{20,}`,
	`AKIA[0-9A-Z]{16}`, `xox[abposr]-[A-Za-z0-9-]{10,}`, `-----BEGIN [A-Z ]*PRIVATE KEY-----`,
]

default allow := false

allow if count(deny) == 0

# --- Corrida -------------------------------------------------------------------------------------

indice(sev) := i if severidades[i] == sev

# Severidad con la que un hallazgo cuenta contra el umbral.
severidad_efectiva(f) := alias_severidad[lower(trim_space(f.severity))] if {
	is_string(f.severity)
	lower(trim_space(f.severity)) in object.keys(alias_severidad)
} else := indeterminada_equivale_a

cuenta(f) if {
	not f.excepcion
	not solo_nuevos_excluye(f)
}

solo_nuevos_excluye(f) if {
	input.only_new
	input.previous_evaluation
	not f.nuevo
}

deny contains sprintf("hallazgo %s alcanza el umbral %s: %s", [severidad_efectiva(f), input.fail_on, object.get(f, "rule", "sin regla")]) if {
	input.kind == "run"
	input.fail_on
	some f in input.findings
	cuenta(f)
	indice(severidad_efectiva(f)) <= indice(input.fail_on)
}

# Una prueba curl marcada como bloqueante que no cumple rechaza la evaluación, sin importar el umbral fail_on. Solo una
# excepción aprobada la deja pasar. Una prueba bloqueante que no se pudo ejecutar (red, tiempo, TLS, error) también
# rechaza (falla cerrado): un servicio caído no desactiva el control. El manifiesto la marca con `sin_ejecutar`.
identificador(f) := object.get(f, "path", object.get(f, "rule", "sin identificar"))

deny contains sprintf("prueba curl bloqueante no cumple: %s", [identificador(f)]) if {
	input.kind == "run"
	some f in input.findings
	f.bloqueante == true
	not f.sin_ejecutar
	not f.excepcion
}

deny contains sprintf("prueba curl bloqueante no se pudo ejecutar: %s", [identificador(f)]) if {
	input.kind == "run"
	some f in input.findings
	f.bloqueante == true
	f.sin_ejecutar == true
	not f.excepcion
}

# Una regla SAST marcada bloqueante en la biblioteca de reglas (omega/reglas_estado.py) rechaza la evaluación apenas
# tiene un hallazgo que cuenta, sin importar el umbral fail_on. Respeta excepciones aprobadas y «solo nuevos». El campo
# es `regla_bloqueante` y no `bloqueante`, que es el de las pruebas curl y tiene otro significado (ver arriba).
deny contains sprintf("regla bloqueante no cumple: %s", [object.get(f, "rule", "sin regla")]) if {
	input.kind == "run"
	some f in input.findings
	f.regla_bloqueante == true
	cuenta(f)
}

deny contains "fuente git* sin secretAliasUsed" if {
	input.kind == "run"
	input.sourceType in tipos_git
	not alias_informado
}

alias_informado if {
	is_string(input.secretAliasUsed)
	input.secretAliasUsed != ""
	not fuente_anonima
}

alias_informado if fuente_anonima

# Decisión deliberada: un repositorio público puede descargarse sin credencial. El Core registra entonces el centinela
# "anónimo" (git_source.ANONIMO) en secretAliasUsed. Los alias de la bóveda son ASCII, así que no puede ser uno real.
# Cualquier otro valor vacío o ausente sigue rechazándose. Si se quisiera exigir alias siempre, basta quitar esta regla.
fuente_anonima if input.secretAliasUsed == "anónimo"

deny contains sprintf("secreto en claro en %s", [donde]) if {
	some donde in ["manifest", "defectdojo"]
	texto := contenido(donde)
	some patron in patrones_secreto
	regex.match(patron, texto)
}

# Los logs no se evalúan: ningún emisor del gate (manifiesto de la corrida, CLI de CI, envío a DefectDojo) los recibe
# ni el informe normalizado los trae. Si algún día se agregan, hace falta una regla nueva y quien los pase.
contenido("manifest") := json.marshal(object.remove(input, ["defectdojo"])) if input.kind == "run"

contenido("defectdojo") := json.marshal(input.defectdojo) if input.kind == "run"

# --- Prueba curl ---------------------------------------------------------------------------------

# El esquema se lee del texto de la URL; el host lo parsea Python (urlsplit) y llega en input.host, para que la
# política y el cliente curl vean el mismo host (p. ej. con https://evil.com?@ok.example/ ambos ven evil.com).
esquema := lower(m[1]) if {
	input.kind == "probe"
	m := regex.find_all_string_submatch_n(`^([A-Za-z][A-Za-z0-9+.-]*)://`, input.url, 1)[0]
}

host := lower(input.host) if {
	input.kind == "probe"
	is_string(input.host)
	input.host != ""
}

deny contains "la URL debe usar https://" if {
	input.kind == "probe"
	esquema != "https"
}

deny contains "URL inválida" if {
	input.kind == "probe"
	not esquema
}

deny contains "URL inválida: falta el host parseado" if {
	input.kind == "probe"
	not host
}

deny contains sprintf("host %s fuera de la lista permitida", [host]) if {
	input.kind == "probe"
	not host in {lower(h) | some h in input.allowlist}
}

deny contains sprintf("destino %s en red bloqueada %s", [ip, cidr]) if {
	input.kind == "probe"
	some ip in direcciones
	some cidr in cidrs_bloqueados
	net.cidr_contains(cidr, ip)
	not interno_declarado(cidr, ip)
}

# Excepción: el host (nombre o IP literal exactos) o una red declarada en input.internal_hosts, y solo frente a un
# rango RFC1918. La URL, el host parseado y las IP resueltas siguen juzgándose como antes.
interno_declarado(cidr, _) if {
	cidr in cidrs_privados_declarables
	host in internos
}

interno_declarado(cidr, ip) if {
	cidr in cidrs_privados_declarables
	some red in internos
	contains(red, "/")
	net.cidr_contains(red, ip)
}

internos := {lower(trim_space(h)) | some h in input.internal_hosts; is_string(h)}

# Direcciones a revisar: las resueltas por el Core y el host si es una IP literal.
direcciones contains ip if some ip in input.resolved_ips

direcciones contains trim(host, "[]") if regex.match(`^\[?[0-9a-fA-F:.]+\]?$`, host)

deny contains sprintf("timeout de %v s supera el máximo de %d s", [input.timeout_s, timeout_max_s]) if {
	input.kind == "probe"
	input.timeout_s > timeout_max_s
}

deny contains sprintf("la cabecera %s no está tapada antes de ejecutar", [h.name]) if {
	input.kind == "probe"
	some h in input.headers
	lower(h.name) in cabeceras_sensibles
	not h.redacted
}
