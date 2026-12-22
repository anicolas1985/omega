# Evidencia SonarQube: comandos curl por control

Equivalente manual de `sonar_evidencias.sh` (checklist de ciberseguridad v4.5): un curl por cada consulta, la variable donde queda la respuesta y cómo se lee el estado de cada control. Todas las consultas son GET, de solo lectura.

Probado contra un servidor simulado, no contra un SonarQube real: los curl piden lo mismo que el script. Antes de usar los estados que informa el script, leer la [sección 5](#5-fallas-del-script-que-cambian-el-resultado): tal como está, GEN-19 da «Cumple» aunque haya vulnerabilidades bajas.

## 1. Variables

### De configuración

| Variable | Valor por defecto en el script | Uso | ¿El script la toma del entorno? |
| --- | --- | --- | --- |
| `SONAR_URL` | `https://<host-sonarqube>` | Dirección del servidor, sin `/` final | No: se edita en el archivo |
| `SONAR_TOKEN` | `squ_REEMPLAZAR` | Token de usuario con permiso Browse sobre el proyecto | **Sí, es la única** |
| `ACTIVO` | `api-transferencias-inmediatas-v2` | `nombre_activo` del Catálogo | No: primer argumento |
| `DOMINIO` | `pagos` | Dominio del Catálogo | No: segundo argumento |
| `BRANCH` | vacío | Rama a consultar; vacío es la principal | No: tercer argumento |
| `AUTH_BASIC` | `false` | `true` envía el token con `-u token:` en lugar de Bearer | No: se edita |
| `INSECURE` | `true` | `true` agrega `-k` (no valida el certificado) | No: se edita |
| `UMBRAL_COBERTURA` | `95` | Porcentaje mínimo de reglas vigentes activas en el perfil | No: se edita |
| `DIAS_MAX_ANALISIS` | `30` | Antigüedad máxima del último análisis, en días | No: se edita |
| `OUT_DIR` | `.` | Carpeta del JSON de salida (solo la usa el script) | No: se edita |

`INSECURE=true` expone el token a quien pueda interceptar la conexión. Lo correcto es usar `INSECURE=false` y confiar en la CA interna con `export CURL_CA_BUNDLE=/ruta/ca-interna.pem`.

### De resultado

Son las mismas que usa el script. Cada curl de la sección 2 deja su respuesta en una.

| Variable | Contenido | Variable | Contenido |
| --- | --- | --- | --- |
| `V` | Validez del token | `HS` | Hotspots |
| `VERSION`, `EDICION` | Versión y edición de SonarQube | `QP` | Perfiles de calidad del proyecto |
| `C`, `S` | Proyecto por clave y por búsqueda | `PKEY`, `PLANG` | Clave y lenguaje de un perfil |
| `KEY` | Clave del proyecto (`dominio.activo`) | `SA`, `SD` | Reglas de seguridad activas y vigentes |
| `M`, `METR` | Métricas y lista de métricas pedidas | `HA`, `HD` | Reglas de hotspot activas y vigentes |
| `AN` | Últimos análisis | `INACT` | Reglas de seguridad vigentes desactivadas |
| `ISS` | Issues de seguridad abiertos | `DEPR` | Cantidad de reglas deprecadas |

### Preparación (una vez por terminal, en bash)

Hacen falta `bash`, `curl` y `jq`. Primero se carga el token sin que quede en el historial:

```text
read -rsp 'Token de SonarQube: ' SONAR_TOKEN; export SONAR_TOKEN
```

Después, el resto:

```bash
export SONAR_URL="https://<host-sonarqube>"
export ACTIVO="api-transferencias-inmediatas-v2"
export DOMINIO="pagos"
export BRANCH=""
export AUTH_BASIC="false"
export INSECURE="true"
export UMBRAL_COBERTURA=95
export DIAS_MAX_ANALISIS=30
export KEY="${DOMINIO}.${ACTIVO}"

SONAR_OPTS=(-sS -f --max-time 60)
[ "$INSECURE" = "true" ] && SONAR_OPTS+=(-k)
if [ "$AUTH_BASIC" = "true" ]; then SONAR_OPTS+=(-u "${SONAR_TOKEN}:")
else SONAR_OPTS+=(-H "Authorization: Bearer ${SONAR_TOKEN}"); fi
RAMA=(); [ -n "$BRANCH" ] && RAMA=(--data-urlencode "branch=${BRANCH}")
```

`-f` no está en el script. Se agrega para que un 401, 403 o 404 se vea como error y no como una respuesta con cero hallazgos.

## 2. Un curl por consulta

### 2.1 Token válido

```bash
V=$(curl "${SONAR_OPTS[@]}" "$SONAR_URL/api/authentication/validate")
jq . <<<"$V"
```

Mirar: `valid` debe ser `true`. Si es `false`, probar `AUTH_BASIC=true` y repetir la preparación.

### 2.2 Versión y edición

```bash
VERSION=$(curl "${SONAR_OPTS[@]}" "$SONAR_URL/api/server/version")
EDICION=$(curl "${SONAR_OPTS[@]}" "$SONAR_URL/api/navigation/global" | jq -r '.edition // "?"')
echo "$VERSION ($EDICION)"
```

Mirar: la versión es texto plano, no JSON. Ambos datos son informativos; no cambian ningún estado.

### 2.3 Proyecto por clave

```bash
C=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/components/show" \
  --data-urlencode "component=$KEY")
jq '.component | {key, name}' <<<"$C"
```

Mirar: que `key` sea el activo esperado. Un 404 significa que no existe con esa clave; un 403, que falta el permiso Browse.

### 2.4 Proyecto por búsqueda (solo si 2.3 falla)

```bash
S=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/components/search" \
  --data-urlencode "qualifiers=TRK" --data-urlencode "ps=100" \
  --data-urlencode "q=$ACTIVO")
jq -r '.components[].key' <<<"$S"
```

Mirar: la clave cuya última parte, después del punto, es igual a `ACTIVO`. El script usa esa o, si no hay, la única que aparezca. Confirmar que es el activo correcto y seguir con `export KEY="<clave-encontrada>"`.

### 2.5 Métricas

```bash
METR="alert_status,vulnerabilities,security_rating,security_hotspots,security_hotspots_reviewed,security_review_rating,bugs,reliability_rating,coverage,ncloc,ncloc_language_distribution"
M=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/measures/component" \
  --data-urlencode "component=$KEY" "${RAMA[@]}" \
  --data-urlencode "metricKeys=$METR")
jq '[.component.measures[] | {(.metric): .value}] | add' <<<"$M"
```

Mirar: `alert_status` (`OK` o `ERROR`, es el quality gate) y `security_rating` y `security_review_rating` (`1.0` es A y `5.0` es E). `ncloc_language_distribution` dice qué lenguajes tiene el proyecto y, por lo tanto, qué perfiles importan en 2.9.

### 2.6 Últimos análisis

```bash
AN=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/project_analyses/search" \
  --data-urlencode "project=$KEY" "${RAMA[@]}" --data-urlencode "ps=5")
jq '[.analyses[].date]' <<<"$AN"
```

Mirar: la primera fecha es la más reciente. No debe tener más de `DIAS_MAX_ANALISIS` días.

### 2.7 Issues de seguridad abiertos

```bash
ISS=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/issues/search" \
  --data-urlencode "componentKeys=$KEY" "${RAMA[@]}" \
  --data-urlencode "impactSoftwareQualities=SECURITY" \
  --data-urlencode "resolved=false" --data-urlencode "ps=500" \
  --data-urlencode "facets=impactSeverities,severities")
jq '{total, facets: [.facets[] | {(.property): [.values[] | select(.count > 0)]}]}' <<<"$ISS"
```

Si responde error porque la versión no conoce `impactSoftwareQualities`:

```bash
# alternativa para versiones anteriores
ISS=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/issues/search" \
  --data-urlencode "componentKeys=$KEY" "${RAMA[@]}" \
  --data-urlencode "types=VULNERABILITY" \
  --data-urlencode "resolved=false" --data-urlencode "ps=500" \
  --data-urlencode "facets=severities")
```

Mirar: `total` y la cantidad por severidad. Si `total` supera 500, la lista está cortada y hay que pedir más páginas con `p=2`, `p=3`, etc.; los conteos de `facets` sí abarcan todo.

### 2.8 Hotspots

```bash
HS=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/hotspots/search" \
  --data-urlencode "projectKey=$KEY" "${RAMA[@]}" --data-urlencode "ps=500")
jq '{total: .paging.total, pendientes: [.hotspots[] | select(.status == "TO_REVIEW") | {ruleKey, component, line, vulnerabilityProbability}]}' <<<"$HS"
```

Mirar: los que tienen `status` igual a `TO_REVIEW`. Rige el mismo corte de 500.

### 2.9 Perfiles de calidad

```bash
QP=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/qualityprofiles/search" \
  --data-urlencode "project=$KEY")
jq -r '.profiles[] | [.key, .language, .name, .rulesUpdatedAt] | @tsv' <<<"$QP"
```

Mirar: la clave del perfil de cada lenguaje que aparezca en `ncloc_language_distribution` (2.5). Elegir uno; con varios lenguajes, repetir 2.10 para cada perfil:

```bash
export PLANG="java"
export PKEY=$(jq -r --arg l "$PLANG" '[.profiles[] | select(.language == $l)][0].key' <<<"$QP")
```

### 2.10 Cobertura del perfil (seis consultas de reglas)

```bash
# Reglas de seguridad activas en el perfil
SA=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=1 -d statuses=READY \
  --data-urlencode "qprofile=$PKEY" -d activation=true -d impactSoftwareQualities=SECURITY | jq '.total // .paging.total')
# Reglas de seguridad vigentes del lenguaje
SD=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=1 -d statuses=READY \
  --data-urlencode "languages=$PLANG" -d impactSoftwareQualities=SECURITY | jq '.total // .paging.total')
# Reglas de hotspot activas en el perfil
HA=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=1 -d statuses=READY \
  --data-urlencode "qprofile=$PKEY" -d activation=true -d types=SECURITY_HOTSPOT | jq '.total // .paging.total')
# Reglas de hotspot vigentes del lenguaje
HD=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=1 -d statuses=READY \
  --data-urlencode "languages=$PLANG" -d types=SECURITY_HOTSPOT | jq '.total // .paging.total')
# Reglas de seguridad vigentes que el perfil tiene desactivadas (hasta 50)
INACT=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=50 -d statuses=READY \
  --data-urlencode "qprofile=$PKEY" -d activation=false --data-urlencode "languages=$PLANG" \
  -d impactSoftwareQualities=SECURITY -d f=name | jq -c '[.rules[] | .key + " " + .name]')
# Reglas deprecadas, que no cuentan para la cobertura
DEPR=$(curl "${SONAR_OPTS[@]}" -G "$SONAR_URL/api/rules/search" -d ps=1 -d statuses=DEPRECATED \
  --data-urlencode "languages=$PLANG" -d impactSoftwareQualities=SECURITY | jq '.total // .paging.total')

jq -n --argjson sa "$SA" --argjson sd "$SD" --argjson ha "$HA" --argjson hd "$HD" --argjson dep "$DEPR" --argjson inact "$INACT" '
  def pct($a; $b): if $b > 0 then ($a * 100 / $b | floor) else null end;
  {seguridad_pct: pct($sa; $sd), hotspot_pct: pct($ha; $hd), deprecadas: $dep, desactivadas: $inact}'
```

Mirar: el menor de los dos porcentajes. La **cobertura suficiente** que usan los controles se cumple cuando el menor entre todos los perfiles del proyecto es mayor o igual que `UMBRAL_COBERTURA`. En `desactivadas` está qué reglas activar para llegar.

## 3. Lectura por control

| Estado | Significado general |
| --- | --- |
| Cumple | Sin hallazgos y con cobertura suficiente del perfil |
| Observado | Sin hallazgos, pero el perfil no tiene suficientes reglas activas: «0 hallazgos» no es concluyente |
| Revisar | Hay hallazgos que analizar o falta una condición |
| No cumple | Solo existe en GEN-19 |

| Control | Consultas | Variables | Cumple | Observado | Revisar o No cumple |
| --- | --- | --- | --- | --- | --- |
| GEN-10 Vulnerabilidades gestionadas | 2.5, 2.6, 2.7, 2.10 | `AN`, `ISS`, `M`, `SA`, `SD`, `HA`, `HD`, `DIAS_MAX_ANALISIS`, `UMBRAL_COBERTURA` | Análisis reciente, 0 graves y cobertura suficiente | Lo mismo, sin cobertura suficiente | Revisar: análisis viejo o inexistente, o alguna grave |
| GEN-19 Sin vulnerabilidades bajas | 2.7, 2.10 | `ISS`, `SA`, `SD`, `HA`, `HD`, `UMBRAL_COBERTURA` | 0 bajas y cobertura suficiente | 0 bajas, sin cobertura suficiente | No cumple: 1 o más bajas |
| GEN-11 Pruebas antes de PROD | 2.5 | `M` | «Cumple (parcial)»: `alert_status` es `OK` | No aplica | Revisar: cualquier otro valor |
| GEN-16 Secretos | 2.7, 2.8, 2.10 | `ISS`, `HS` y cobertura | 0 hallazgos y cobertura suficiente | 0 hallazgos, sin cobertura suficiente | Revisar: 1 o más |
| BFF-API-04 Inyección | 2.7, 2.8, 2.10 | Ídem GEN-16 | Ídem | Ídem | Ídem |
| GEN-09 Logs | 2.7, 2.8, 2.10 | Ídem GEN-16 | Ídem | Ídem | Ídem |
| GEN-17 / BFF-API-02 Cifrado y TLS | 2.7, 2.8, 2.10 | Ídem GEN-16 | Ídem | Ídem | Ídem |
| FE-WEB-03 XSS (solo frontend) | 2.7, 2.8, 2.10 | Ídem GEN-16 | Ídem | Ídem | Ídem |
| INFRA&CLOUD-02/04 Contenedores | 2.7, 2.8, 2.10 | Ídem GEN-16 | Ídem | Ídem | Ídem |
| HOTSPOTS | 2.8, 2.5 | `HS`, `M` | 0 en `TO_REVIEW` | No aplica: no mira la cobertura | Revisar: 1 o más en `TO_REVIEW` |

Graves son `BLOCKER`, `HIGH`, `MEDIUM`, `CRITICAL` y `MAJOR`. Bajas son `LOW`, `INFO` y `MINOR`. Se usan las cantidades de `impactSeverities` y, si dan 0, las de `severities`.

Estos controles quedan cubiertos solo en parte. GEN-10 necesita además el análisis de dependencias (SCA) y el pentest, y GEN-11 el pentest (Jira CISO). «Cumple» en FE-WEB-03 o en INFRA&CLOUD-02/04 no dice nada si el proyecto no tiene frontend o no analiza Docker ni Kubernetes: en ese caso corresponde «No aplica», que el script no contempla.

### GEN-10

```bash
export GEN_10_ULTIMO=$(jq -r '.analyses[0].date // "sin análisis"' <<<"$AN")
export GEN_10_GRAVES=$(jq '
  ([.facets[] | .property as $p | .values[] | {key: ($p + ":" + .val), value: .count}] | from_entries) as $s
  | ["BLOCKER","HIGH","MEDIUM","CRITICAL","MAJOR"] as $l
  | ([$l[] | $s["impactSeverities:" + .] // 0] | add) as $a
  | if $a > 0 then $a else ([$l[] | $s["severities:" + .] // 0] | add) end' <<<"$ISS")
echo "Último análisis: $GEN_10_ULTIMO | graves: $GEN_10_GRAVES"
```

### GEN-19

```bash
export GEN_19_BAJAS=$(jq '
  ([.facets[] | .property as $p | .values[] | {key: ($p + ":" + .val), value: .count}] | from_entries) as $s
  | ["LOW","INFO","MINOR"] as $l
  | ([$l[] | $s["impactSeverities:" + .] // 0] | add) as $a
  | if $a > 0 then $a else ([$l[] | $s["severities:" + .] // 0] | add) end' <<<"$ISS")
echo "Bajas: $GEN_19_BAJAS"
```

### GEN-11

```bash
export GEN_11_GATE=$(jq -r '.component.measures[] | select(.metric == "alert_status") | .value' <<<"$M")
echo "Quality gate: $GEN_11_GATE"
```

### Controles por grupo de reglas

GEN-16, BFF-API-04, GEN-09, GEN-17 / BFF-API-02, FE-WEB-03 e INFRA&CLOUD-02/04 salen de las mismas dos respuestas (`ISS` y `HS`), filtradas por regla. Esta función hace el filtro:

```bash
hallazgos() {  # hallazgos <regex de reglas>
  printf '%s\n%s\n' "$ISS" "$HS" | jq -s --arg re "$1" '
    [(.[0].issues[] | select(.rule | test($re))
        | {tipo: "issue", regla: .rule, severidad: (.impacts[0].severity // .severity), archivo: .component, linea: .line, msg: .message}),
     (.[1].hotspots[] | select(.status == "TO_REVIEW") | select((.ruleKey // "") | test($re))
        | {tipo: "hotspot", regla: .ruleKey, severidad: .vulnerabilityProbability, archivo: .component, linea: .line, msg: .message})]'
}

export RE_GEN_16='S2068|S6418|S6290|S6292|S6334|S6335|S6336|S6337|S6338|S6652|S6687|S6702|secrets:'
export RE_BFF_API_04='S3649|S2076|S2078|S2091|S5144|S5145|S5146|S5147|S5167|S6096|S2083|S6287|S2631|S6173|S2755'
export RE_GEN_09='S2629|S4507|S4792'
export RE_GEN_17='S4423|S5542|S5547|S4830|S5527|S4426|S2245|S4790|S5332'
export RE_FE_WEB_03='S5131|S5247|S6268|S5696'
export RE_INFRA_CLOUD='docker:|kubernetes:|S6471|S6865|S6870|S6868'

GEN_16=$(hallazgos "$RE_GEN_16");           jq length <<<"$GEN_16"
BFF_API_04=$(hallazgos "$RE_BFF_API_04");   jq length <<<"$BFF_API_04"
GEN_09=$(hallazgos "$RE_GEN_09");           jq length <<<"$GEN_09"
GEN_17=$(hallazgos "$RE_GEN_17");           jq length <<<"$GEN_17"   # también BFF-API-02
FE_WEB_03=$(hallazgos "$RE_FE_WEB_03");     jq length <<<"$FE_WEB_03"
INFRA_CLOUD=$(hallazgos "$RE_INFRA_CLOUD"); jq length <<<"$INFRA_CLOUD"
```

Cada línea imprime la cantidad. Para ver el detalle de uno: `jq . <<<"$GEN_16"`.

### HOTSPOTS

```bash
export HOTSPOTS_PENDIENTES=$(jq '[.hotspots[] | select(.status == "TO_REVIEW")] | length' <<<"$HS")
echo "Hotspots sin revisar: $HOTSPOTS_PENDIENTES"
```

## 4. Cargarlos como prueba curl en OMEGA

Las pruebas curl de OMEGA ([guía](../curls-operacion.md)) no leen variables de entorno. La correspondencia es:

| En la terminal | En OMEGA |
| --- | --- |
| `SONAR_TOKEN` | `${SECRETO:sonar-token}`: alias en la bóveda, `kind` `header_token` y `source_match` `curl` |
| `KEY` | `${sonar_key}`: variable del nodo del catálogo |
| `SONAR_URL` | El host escrito literalmente en el curl y declarado en los hosts permitidos (no se admite como variable) |
| `INSECURE=true` | `-k` y `permitir_tls_inseguro: true` en la prueba |
| `--max-time 60` | Máximo 10 segundos por paso |

Si el SonarQube es interno, su host debe estar además en `OMEGA_DESTINOS_INTERNOS`, y plataforma debe habilitar la salida del Core ([política de red](../curls-evaluacion-red.md)). Solo se admite `https`.

Esta prueba cubre lo que se puede decidir con un criterio simple: token, quality gate, issues bajos y hotspots sin revisar. Reemplazar `sonarqube.ejemplo.test` por el host real. Usa `ps=1` y mira el total porque OMEGA lee hasta 1 MiB de respuesta.

```json
{
  "version": 1,
  "nombre": "Evidencia SonarQube",
  "hosts_permitidos": ["sonarqube.ejemplo.test"],
  "permitir_tls_inseguro": false,
  "severidad": "media",
  "variables": {"sonar_key": "pagos.api-transferencias-inmediatas-v2"},
  "pasos": [
    {
      "id": "token",
      "curl": "curl -sS https://sonarqube.ejemplo.test/api/authentication/validate -H 'Authorization: Bearer ${SECRETO:sonar-token}'",
      "criterio": {"tipo": "json", "ruta": "$.valid", "igual": true, "descripcion": "El token es válido"},
      "continuar_si_falla": "abortar"
    },
    {
      "id": "gen_11",
      "curl": "curl -sS -G https://sonarqube.ejemplo.test/api/measures/component --data-urlencode 'component=${sonar_key}' -d metricKeys=alert_status -H 'Authorization: Bearer ${SECRETO:sonar-token}'",
      "criterio": {"tipo": "json", "ruta": "$.component.measures[0].value", "igual": "OK", "descripcion": "GEN-11: el quality gate está en OK"}
    },
    {
      "id": "gen_19",
      "curl": "curl -sS -G https://sonarqube.ejemplo.test/api/issues/search --data-urlencode 'componentKeys=${sonar_key}' -d impactSoftwareQualities=SECURITY -d impactSeverities=LOW,INFO -d resolved=false -d ps=1 -H 'Authorization: Bearer ${SECRETO:sonar-token}'",
      "criterio": {"tipo": "json", "ruta": "$.total", "igual": 0, "descripcion": "GEN-19: sin vulnerabilidades bajas abiertas"}
    },
    {
      "id": "hotspots",
      "curl": "curl -sS -G https://sonarqube.ejemplo.test/api/hotspots/search --data-urlencode 'projectKey=${sonar_key}' -d status=TO_REVIEW -d ps=1 -H 'Authorization: Bearer ${SECRETO:sonar-token}'",
      "criterio": {"tipo": "json", "ruta": "$.paging.total", "igual": 0, "descripcion": "HOTSPOTS: ninguno sin revisar"}
    }
  ]
}
```

La cobertura del perfil y los grupos de reglas necesitan cálculos que el criterio de una prueba curl no hace: para esos controles sirven los comandos de la sección 3. Por eso un `cumple` de `gen_19` en OMEGA no distingue «Cumple» de «Observado».

## 5. Fallas del script que cambian el resultado

Las cuatro se reprodujeron ejecutando el script contra el servidor simulado, con `jq` 1.7. Los comandos de este documento no las tienen.

| Falla | Efecto | Corrección en el script |
| --- | --- | --- |
| `sev` arma objetos `{k:…, v:…}` y `from_entries` de `jq` no reconoce `v`; el error queda oculto por el `?` | **Las cantidades por severidad dan siempre 0.** GEN-19 nunca da «No cumple» y GEN-10 puede dar «Cumple» con vulnerabilidades graves | Usar `{key:($p+":"+.val), value:.count}` |
| Si `issues/search` o `hotspots/search` responden 403 u otro error, se cuentan como 0 hallazgos | GEN-10, GEN-19, HOTSPOTS y los controles por grupo dan «Cumple»; solo queda una línea `ERR:` al final | Si hay errores en `ERRORES`, no informar «Cumple» |
| `ISS` y `HS` se pasan a `jq` como argumento | Con muchos issues falla con `Argument list too long` y la evidencia sale vacía | Pasarlos por archivo con `--slurpfile` |
| `rating` no contempla una métrica ausente | Con un proyecto sin métricas de rating, `jq` falla con `Cannot index object with null` y la evidencia sale vacía | Usar `if . == null then null else … end` |

Mientras no se corrija la primera, no usar como evidencia los estados de GEN-10 y GEN-19 que haya informado el script.

## 6. Parámetros con aviso de baja en SonarQube

El script y estos comandos usan `componentKeys` y `projectKey`, que SonarQube marca como obsoletos desde la 10.2, y `types`, desde la 10.4 ([aviso de 2026.1](https://community.sonarsource.com/t/sonarlint-sync-with-sonarqube-2026-1-fails-due-to-deprecated-api-parameters/180735), [aviso de 10.4](https://community.sonarsource.com/t/api-issue-api-issues-search-types-is-deprecated/110588)). Si el servidor los rechaza, probar `components` en lugar de `componentKeys` y consultar en `<SONAR_URL>/web_api` los nombres que acepta esa versión. Para autenticarse, SonarSource recomienda Bearer ([documentación](https://docs.sonarsource.com/sonarqube-server/2026.1/extension-guide/web-api)).
