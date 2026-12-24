package omega.gate_test

import rego.v1

import data.omega.gate

corrida := {"kind": "run", "fail_on": "alta", "findings": [{"severity": "media", "rule": "r1"}]}

test_corrida_bajo_umbral_pasa if gate.allow with input as corrida

test_corrida_sobre_umbral_rechaza if {
	not gate.allow with input as object.union(corrida, {"findings": [{"severity": "critica", "rule": "r2"}]})
}

test_excepcion_no_cuenta if {
	gate.allow with input as object.union(corrida, {"findings": [{"severity": "critica", "rule": "r", "excepcion": true}]})
}

test_solo_nuevos if {
	viejo := {"severity": "alta", "rule": "r"}
	gate.allow with input as object.union(corrida, {"only_new": true, "previous_evaluation": true, "findings": [viejo]})
	not gate.allow with input as object.union(corrida, {"only_new": true, "previous_evaluation": false, "findings": [viejo]})
}

# Una severidad que el motor no pudo clasificar cuenta como "media" para el umbral (mejor bloquear que aprobar en silencio).
test_indeterminada_cuenta_como_media if {
	hallazgo := {"severity": "indeterminada", "rule": "r"}
	not gate.allow with input as object.union(corrida, {"fail_on": "media", "findings": [hallazgo]})
	not gate.allow with input as object.union(corrida, {"fail_on": "baja", "findings": [hallazgo]})
	gate.allow with input as object.union(corrida, {"fail_on": "alta", "findings": [hallazgo]})
	gate.allow with input as object.union(corrida, {"fail_on": "media", "findings": [object.union(hallazgo, {"excepcion": true})]})
}

test_indeterminada_equivale_a_media if gate.indeterminada_equivale_a == "media"

test_variantes_de_severidad_se_normalizan if {
	every sev in ["critical", "Critica", "CRITICA", "crítica"] {
		not gate.allow with input as object.union(corrida, {"findings": [{"severity": sev, "rule": "r"}]})
	}
	every sev in ["alta", "Alta", "HIGH", "high"] {
		not gate.allow with input as object.union(corrida, {"findings": [{"severity": sev, "rule": "r"}]})
	}
	gate.allow with input as object.union(corrida, {"findings": [{"severity": "LOW", "rule": "r"}]})
}

test_severidad_desconocida_no_se_aprueba_en_silencio if {
	not gate.allow with input as object.union(corrida, {"fail_on": "media", "findings": [{"severity": "rarisima", "rule": "r"}]})
	not gate.allow with input as object.union(corrida, {"fail_on": "media", "findings": [{"rule": "sin-severidad"}]})
}

test_informativa_no_bloquea if {
	gate.allow with input as object.union(corrida, {"fail_on": "baja", "findings": [{"severity": "informativa", "rule": "r"}]})
}

test_sin_umbral_no_bloquea if gate.allow with input as {"kind": "run", "findings": [{"severity": "critica", "rule": "r"}]}

test_git_sin_alias_rechaza if {
	not gate.allow with input as object.union(corrida, {"sourceType": "github"})
	not gate.allow with input as object.union(corrida, {"sourceType": "gitlab", "secretAliasUsed": null})
	gate.allow with input as object.union(corrida, {"sourceType": "github", "secretAliasUsed": "git-corp-ro"})
	gate.allow with input as object.union(corrida, {"sourceType": "zip"})
}

# El valor "anónimo" (descarga sin credencial de un repositorio público) es un caso permitido a propósito.
test_fuente_anonima_se_permite_a_proposito if {
	every tipo in ["git", "github", "gitlab", "bitbucket", "azure-devops-git"] {
		gate.allow with input as object.union(corrida, {"sourceType": tipo, "secretAliasUsed": "anónimo"})
	}
	motivos := gate.deny with input as object.union(corrida, {"sourceType": "github", "secretAliasUsed": "anónimo"})
	count(motivos) == 0
}

test_anonimo_no_relaja_otros_controles if {
	not gate.allow with input as object.union(corrida, {"sourceType": "github", "secretAliasUsed": "anónimo", "fail_on": "media", "findings": [{"severity": "alta", "rule": "r"}]})
	not gate.allow with input as object.union(corrida, {"sourceType": "github", "secretAliasUsed": ""})
}

test_todos_los_tipos_git_exigen_alias if {
	every tipo in ["git", "github", "gitlab", "bitbucket", "azure-devops-git"] {
		not gate.allow with input as object.union(corrida, {"sourceType": tipo})
		gate.allow with input as object.union(corrida, {"sourceType": tipo, "secretAliasUsed": "git-corp-ro"})
	}
	gate.allow with input as object.union(corrida, {"sourceType": "gitoso"})
}

test_secreto_en_claro_rechaza if {
	not gate.allow with input as object.union(corrida, {"defectdojo": {"d": "AKIAABCDEFGHIJKLMNOP"}})
	not gate.allow with input as object.union(corrida, {"findings": [{"severity": "baja", "rule": "ghp_0123456789abcdefghijABCDEFGHIJ0123456789"}]})
}

# La regla "secreto en claro en logs" se quitó por no recibir nunca datos: este test fija que no existe (ver la política).
test_no_hay_regla_de_logs if {
	motivos := gate.deny with input as object.union(corrida, {"logs": ["ghp_0123456789abcdefghijABCDEFGHIJ0123456789"]})
	count({m | some m in motivos; contains(m, "logs")}) == 0
}

sonda := {"kind": "probe", "url": "https://api.ejemplo.com/salud", "host": "api.ejemplo.com", "allowlist": ["api.ejemplo.com"], "timeout_s": 10, "headers": [{"name": "Authorization", "redacted": true}]}

test_sonda_valida if gate.allow with input as sonda

test_sonda_http_rechaza if not gate.allow with input as object.union(sonda, {"url": "http://api.ejemplo.com/"})

test_sonda_fuera_de_lista if not gate.allow with input as object.union(sonda, {"url": "https://otro.com/", "host": "otro.com"})

# El host lo parsea Python (urlsplit) y llega en input.host: la política ya no lo extrae de la URL con una regex.
test_sonda_host_viene_de_python if {
	url := "https://evil.com?@ok.example/"
	not gate.allow with input as object.union(sonda, {"url": url, "host": "evil.com", "allowlist": ["ok.example"]})
	gate.allow with input as object.union(sonda, {"url": url, "host": "ok.example", "allowlist": ["ok.example"]})
}

test_sonda_sin_host_rechaza if {
	not gate.allow with input as object.remove(sonda, ["host"])
	not gate.allow with input as object.union(sonda, {"host": ""})
	not gate.allow with input as object.union(sonda, {"host": 5})
}

test_sonda_redes_bloqueadas if {
	every ip in [
		"127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "::1",
		"192.0.0.8", "198.18.0.1", "198.19.255.255", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
	] {
		not gate.allow with input as object.union(sonda, {"resolved_ips": [ip]})
	}
	gate.allow with input as object.union(sonda, {"resolved_ips": ["93.184.216.34"]})
}

test_sonda_ip_literal if {
	not gate.allow with input as object.union(sonda, {"url": "https://169.254.169.254/latest", "host": "169.254.169.254", "allowlist": ["169.254.169.254"]})
}

test_sonda_timeout if not gate.allow with input as object.union(sonda, {"timeout_s": 11})

test_sonda_cabecera_sin_tapar if {
	not gate.allow with input as object.union(sonda, {"headers": [{"name": "Authorization", "redacted": false}]})
}

# --- Destinos internos declarados (OMEGA_DESTINOS_INTERNOS -> input.internal_hosts) ---

interna := object.union(sonda, {"url": "https://api.interna/salud", "host": "api.interna", "allowlist": ["api.interna"], "resolved_ips": ["10.1.2.3"]})

test_interno_declarado_se_permite if {
	gate.allow with input as object.union(interna, {"internal_hosts": ["api.interna"]})
	gate.allow with input as object.union(interna, {"internal_hosts": ["API.Interna"]})
	gate.allow with input as object.union(interna, {"internal_hosts": ["10.0.0.0/8"]})
	every ip in ["10.1.2.3", "172.20.0.1", "192.168.1.1"] {
		gate.allow with input as object.union(interna, {"internal_hosts": ["api.interna"], "resolved_ips": [ip]})
	}
}

test_interno_no_declarado_se_bloquea if {
	not gate.allow with input as interna
	not gate.allow with input as object.union(interna, {"internal_hosts": []})
	not gate.allow with input as object.union(interna, {"internal_hosts": ["otro.interna"]})
	not gate.allow with input as object.union(interna, {"internal_hosts": ["192.168.0.0/16"]})
}

test_interno_declarado_no_abre_loopback_ni_metadata if {
	every ip in ["127.0.0.1", "::1", "169.254.169.254", "169.254.1.1", "100.64.0.1", "0.0.0.1", "224.0.0.1", "fe80::1", "fc00::1"] {
		not gate.allow with input as object.union(interna, {"internal_hosts": ["api.interna", "0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16"], "resolved_ips": [ip]})
	}
}

test_interno_declarado_con_una_ip_prohibida_se_bloquea if {
	not gate.allow with input as object.union(interna, {"internal_hosts": ["api.interna"], "resolved_ips": ["10.1.2.3", "127.0.0.1"]})
}

test_ip_literal_interna_declarada if {
	literal := object.union(sonda, {"url": "https://10.1.2.3/", "host": "10.1.2.3", "allowlist": ["10.1.2.3"], "resolved_ips": ["10.1.2.3"]})
	not gate.allow with input as literal
	gate.allow with input as object.union(literal, {"internal_hosts": ["10.1.2.3"]})
	loop := object.union(literal, {"url": "https://127.0.0.1/", "host": "127.0.0.1", "allowlist": ["127.0.0.1"], "resolved_ips": ["127.0.0.1"], "internal_hosts": ["127.0.0.1"]})
	not gate.allow with input as loop
}

test_interno_declarado_sigue_exigiendo_https if {
	not gate.allow with input as object.union(interna, {"url": "http://api.interna/", "internal_hosts": ["api.interna"]})
}

test_interno_declarado_sigue_exigiendo_allowlist if {
	not gate.allow with input as object.union(interna, {"allowlist": ["otro.com"], "internal_hosts": ["api.interna"]})
}

# --- Pruebas curl bloqueantes ---------------------------------------------------------------------

test_curl_bloqueante_que_no_cumple_rechaza if {
	r := gate.deny with input as {"kind": "run", "findings": [{"severity": "baja", "rule": "curl-prueba", "bloqueante": true}]}
	count(r) == 1
}

test_curl_bloqueante_rechaza_sin_umbral if {
	not gate.allow with input as {"kind": "run", "findings": [{"severity": "informativa", "rule": "curl-prueba", "bloqueante": true}]}
}

test_curl_no_bloqueante_no_rechaza_sin_umbral if {
	gate.allow with input as {"kind": "run", "findings": [{"severity": "critica", "rule": "curl-prueba"}]}
}

test_curl_bloqueante_con_excepcion_pasa if {
	gate.allow with input as {"kind": "run", "findings": [{"severity": "alta", "rule": "curl-prueba", "bloqueante": true, "excepcion": true}]}
}

test_curl_bloqueante_no_se_excluye_por_solo_nuevos if {
	not gate.allow with input as {
		"kind": "run", "only_new": true, "previous_evaluation": true, "fail_on": "critica",
		"findings": [{"severity": "baja", "rule": "curl-prueba", "bloqueante": true, "nuevo": false}],
	}
}

test_bloqueante_falso_no_rechaza if {
	gate.allow with input as {"kind": "run", "findings": [{"severity": "alta", "rule": "curl-prueba", "bloqueante": false}]}
}

test_curl_bloqueante_no_ejecutada_rechaza_con_identificador if {
	r := gate.deny with input as {"kind": "run", "findings": [{"severity": "informativa", "rule": "curl-prueba", "path": "curl:p1:error", "bloqueante": true, "sin_ejecutar": true}]}
	"prueba curl bloqueante no se pudo ejecutar: curl:p1:error" in r
	count(r) == 1
}

test_curl_bloqueante_no_ejecutada_con_excepcion_pasa if {
	gate.allow with input as {"kind": "run", "findings": [{"severity": "informativa", "rule": "curl-prueba", "bloqueante": true, "sin_ejecutar": true, "excepcion": true}]}
}

test_curl_no_bloqueante_no_ejecutada_no_rechaza if {
	gate.allow with input as {"kind": "run", "findings": [{"severity": "informativa", "rule": "curl-prueba", "path": "curl:p1:error", "sin_ejecutar": true}]}
}

test_curl_bloqueante_mensaje_cita_la_prueba if {
	r := gate.deny with input as {"kind": "run", "findings": [{"severity": "baja", "rule": "curl-prueba", "path": "curl:p2:1:abc", "bloqueante": true}]}
	"prueba curl bloqueante no cumple: curl:p2:1:abc" in r
}

# --- Reglas SAST bloqueantes (biblioteca de reglas) -----------------------------------------------

test_regla_bloqueante_rechaza_aunque_fail_on_sea_critica if {
	r := gate.deny with input as {"kind": "run", "fail_on": "critica", "findings": [{"severity": "baja", "rule": "ogr-python-x", "regla_bloqueante": true}]}
	r == {"regla bloqueante no cumple: ogr-python-x"}
}

test_regla_bloqueante_con_excepcion_no_rechaza if {
	gate.allow with input as {"kind": "run", "fail_on": "critica", "findings": [{"severity": "alta", "rule": "ogr-python-x", "regla_bloqueante": true, "excepcion": true}]}
}

test_regla_bloqueante_con_solo_nuevos_y_no_nuevo_no_rechaza if {
	gate.allow with input as {
		"kind": "run", "only_new": true, "previous_evaluation": true, "fail_on": "critica",
		"findings": [{"severity": "alta", "rule": "ogr-python-x", "regla_bloqueante": true, "nuevo": false}],
	}
}

test_regla_bloqueante_con_solo_nuevos_y_nuevo_rechaza if {
	not gate.allow with input as {
		"kind": "run", "only_new": true, "previous_evaluation": true, "fail_on": "critica",
		"findings": [{"severity": "alta", "rule": "ogr-python-x", "regla_bloqueante": true, "nuevo": true}],
	}
}

test_hallazgo_informativo_sin_regla_bloqueante_no_rechaza if {
	gate.allow with input as {"kind": "run", "fail_on": "critica", "findings": [{"severity": "alta", "rule": "ogr-python-x"}]}
}

test_regla_bloqueante_falso_no_rechaza if {
	gate.allow with input as {"kind": "run", "fail_on": "critica", "findings": [{"severity": "alta", "rule": "ogr-python-x", "regla_bloqueante": false}]}
}
