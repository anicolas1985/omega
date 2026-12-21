# OMEGA v2 · Identidad, roles y aprobación de informes

## Identidad local

OMEGA exige sesión para todo dato y toda acción. El estado, el inicio y el retorno de OIDC son públicos para permitir el ingreso, al igual que la pantalla de acceso.

- **Contraseñas:** PBKDF2-HMAC-SHA256 con sal aleatoria por usuario. Mínimo 12 caracteres.
- **Sesiones:** cookie `omega_sesion` con `HttpOnly` y `SameSite=Strict`. Con `OMEGA_COOKIE_SECURE=1` (obligatorio en el perfil `production`) se llama `__Host-omega_sesion` y lleva `Secure`; el prefijo impide que otro host del dominio la reemplace. Al pasar a ese modo, las sesiones abiertas se cierran una vez. No hay límite de sesiones simultáneas por cuenta: cada ingreso abre una nueva, y desactivar al usuario o cambiarle el rol, la contraseña o el segundo factor cierra todas. Cambiar la propia contraseña cierra las demás. En la base solo queda el hash del token. Vencen a las 8 horas o después de 60 minutos sin uso.
- **Bloqueo:** 5 intentos fallidos bloquean el usuario por 10 minutos. Un usuario inexistente responde igual que una contraseña incorrecta.
- **Cambios en la cuenta:** cambiar el rol, desactivar o restablecer la contraseña cierra todas las sesiones de ese usuario. Siempre tiene que quedar un administrador activo.
- **CSRF:** toda escritura exige la cabecera `X-OMEGA-CSRF: 1` y el mismo origen.

| Rol | Puede |
| --- | --- |
| lector | Consultar tablero, evaluaciones, hallazgos, evidencias, arquitectura e informes |
| analista | Lo anterior, más crear y cancelar evaluaciones, cargar fuentes, administrar el catálogo, editar arquitectura y preparar versiones de informe para aprobar |
| revisor | Lo anterior, más aprobar, rechazar y publicar informes, enviar hallazgos a DefectDojo y validar revisiones de arquitectura |
| admin | Lo anterior, más administrar usuarios, roles y ajustes, y consultar la auditoría |
| auditor | Fuera de la jerarquía: consultar lo mismo que un lector (incluidas las versiones de informe y su registro editorial) y la auditoría, sin acciones de escritura |

La auditoría (`audit_log`) es de solo agregado: SQLite rechaza por trigger cualquier `UPDATE` o `DELETE`.

### Alta inicial y recuperación

- La primera vez, `ops/omega/bootstrap-cleanbreak.sh` genera una contraseña aleatoria en el entorno de despliegue, en `~/.local/share/omega-auth/admin-password` (permisos `0600`), y crea el Secret `omega-auth`. El Core lo monta en solo lectura. El script nunca imprime la contraseña ni la sube a Git.
- El Core crea el usuario `admin` desde ese Secret solo si la base no tiene usuarios. La cuenta nace con cambio obligatorio: en el primer ingreso OMEGA pide una contraseña nueva (`POST /api/session/password`) y no permite otra operación hasta que la cambies.
- Después del cambio, el archivo `admin-password` (en el entorno de despliegue y en `docker/secretos/` del modo Docker) ya no es la contraseña vigente. Borralo o rotalo, y rotá también el Secret `omega-auth` para que no quede una clave inicial guardada.
- Si se pierde el acceso, desdel entorno de despliegue:

  ```bash
  read -rs NUEVA && printf '%s\n' "$NUEVA" | kubectl --context ${KUBE_CONTEXT:-$(kubectl config current-context)} -n omega-system \
    exec -i deploy/omega-core -- python3 -m omega.auth restablecer admin; unset NUEVA
  ```

### Endurecimiento del ingreso local

- **Mensaje uniforme.** Usuario inexistente, contraseña incorrecta, cuenta bloqueada y IP limitada responden lo mismo (401) y tardan parecido, así no se averigua qué usuarios existen.
- **Límite por usuario y por IP.** Cinco fallos bloquean al usuario diez minutos. Además, 20 fallos desde una misma IP en diez minutos bloquean los intentos desde esa IP, sin importar el usuario probado.
- **IP del cliente.** Es la del socket. `X-Forwarded-For` solo se toma si el pedido llega desde un proxy listado en `OMEGA_PROXIES_CONFIABLES` (IP o redes CIDR separadas por comas); se lee de derecha a izquierda hasta la primera dirección no confiable. Sin la variable, la cabecera se ignora. **Detrás de un Ingress o proxy hay que declararla** (K8s: variable de entorno del Core; compose: `OMEGA_PROXIES_CONFIABLES`); si no, todos los clientes comparten la IP del proxy y 20 fallos de cualquiera bloquean el login de todos, incluido el ingreso de emergencia. Decisión: el bloqueo por IP no se exceptúa para admins, porque eso dejaría a un atacante probar contraseñas de admin sin tope por IP. El contador es en memoria por proceso: con más de una réplica del Core el límite se multiplica por las réplicas (hoy hay una).
- **Rutas de la propia cuenta.** Cambio de contraseña y baja de MFA cuentan los fallos contra el usuario y la IP real, y se rechazan mientras la cuenta o la IP estén bloqueadas, igual que el login.
- **Proxy de salida.** Las conexiones salientes ignoran `HTTPS_PROXY`/`https_proxy` para que la validación anti-SSRF se haga contra el destino real. Quien necesite salir por un proxy tiene que declarar el destino interno en `OMEGA_DESTINOS_INTERNOS`; NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) y 6to4 (`2002::/16`) se rechazan siempre.
- **Trivy en CI.** El escaneo de imagen y de Swagger UI solo informa a propósito: el informe se adjunta al job y un umbral bloqueante queda para cuando haya una línea base de vulnerabilidades aceptadas.
- **Contraseñas.** De 12 a 256 caracteres, sin las más comunes (lista local en `omega/auth.py`). PBKDF2-HMAC-SHA256 con 600.000 vueltas; las cuentas con menos se actualizan solas al ingresar.
- **Inactividad.** La sesión se cierra a los 30 minutos sin actividad. Se ajusta con `OMEGA_INACTIVIDAD_MINUTOS` (5 a 480; se recomiendan 15 a 30).
- **Verificación en dos pasos (TOTP, RFC 6238).** Cada usuario local la activa en **Ajustes → Mi cuenta** con una app autenticadora (`/api/session/mfa/setup` y `/enable`) y recibe 8 códigos de recuperación de un solo uso, que se guardan hasheados. Al ingresar se pide el código (`code`). Quien pierda el dispositivo usa un código de recuperación, o un administrador la desactiva con `POST /api/users/{usuario}` y `{"mfa": false}`. El secreto se guarda cifrado con age y la identidad de la bóveda ([totp-cifrado.md](seguridad/totp-cifrado.md): modos de falla, recuperación y rotación). Todo queda en la auditoría (`mfa.alta`, `mfa.baja`, `mfa.recuperacion`, `mfa.fallida`). Las cuentas de Entra ID quedan exentas: su segundo factor se gestiona en Entra.

### Usuarios del smoke de despliegue

El smoke del entorno de despliegue crea o reactiva `smoke.analista` y `smoke.revisor`, cada uno con una contraseña aleatoria por corrida que entra por stdin. Los desactiva al terminar. Así el smoke no depende de la contraseña de `admin`.

## Aprobación de informes con cuatro ojos

Retirada el 28/11/2026 y reconstruida dentro de OMEGA por decisión del 19/12/2026 (cambio 11 de [arquitectura objetivo](ARQUITECTURA_OBJETIVO.md)). Vive en `omega/informes_guardados.py`, sobre la misma tabla `report_versions`, así que las versiones históricas siguen valiendo.

**Evaluación → Versión (borrador) → En revisión → Aprobada o rechazada → Publicada**

1. **Crear versión** (analista, en la pestaña *Informes* de la evaluación): congela el Informe Ejecutivo, la Evaluación Técnica o el Plan de Remediación de una evaluación finalizada, parcial o con evidencia de alguna herramienta. Guarda el contenido JSON canónico con su SHA-256 y numera versiones por evaluación y tipo.
2. **Enviar a revisión** (analista).
3. **Aprobar o rechazar** (revisor, desde *Aprobaciones* o la evaluación), con control de **cuatro ojos**: quien preparó o envió la versión no puede decidirla, aunque sea revisor o admin. Un resultado **parcial** solo se aprueba con una justificación de al menos 20 caracteres. Un rechazo exige motivo de al menos 10.
4. **Publicar** (revisor) una versión aprobada.

**Evidencia.** Cada paso queda en la auditoría con el actor y la huella: `informe.borrador`, `informe.revision`, `informe.aprobado`, `informe.rechazado`, `informe.publicado`. Un intento de decidir una versión propia también queda registrado (`informe.cuatro_ojos`). El auditor consulta las versiones y la auditoría sin poder actuar.

SQLite impide por trigger modificar el contenido, la huella o el autor, borrar versiones y cambiar una versión publicada o rechazada. Cualquier corrección genera una versión nueva. Una evaluación con versiones no se puede eliminar. Las versiones se descargan en HTML y PDF (`/api/reports/{version}/html|pdf`) con el estado en el encabezado y el registro editorial completo (quién, cuándo, justificación y huella); si la huella no coincide, el encabezado dice «NO USAR». El PDF se genera sin dependencias externas y no lleva metadatos de autor ni de herramienta.

El informe por evaluación (`/api/evaluations/{evaluacion}/reports/...`) sigue disponible sin versionar y dice «GENERADO POR OMEGA». La aprobación del informe es independiente del envío de hallazgos a DefectDojo, donde se sigue gestionando la aceptación de riesgo de cada hallazgo.

## Límites actuales

- OMEGA admite identidad local y [SSO con Microsoft Entra ID](#sso-con-microsoft-entra-id). Configurá MFA en Entra mediante las políticas de la organización.
- El laboratorio publica OMEGA por Ingress (puertos 80 y 443) y también por port-forward en loopback. Para publicar por HTTPS definí `OMEGA_PROFILE=production` en el Core; el overlay corporativo ya lo hace y la base de `infra/k8s` no. Activa cookies Secure y rechaza `OMEGA_COOKIE_SECURE=0`. El perfil predeterminado `local` queda reservado al túnel HTTP.
- El PDF es de texto (Helvetica) y no lleva firma digital. La integridad se acredita con la huella SHA-256 registrada.

## Priorización por explotabilidad

Cada hallazgo tiene dos datos separados: su **severidad técnica**, que informa el motor, y su **prioridad de tratamiento**.

| Prioridad | Criterio |
| --- | --- |
| P0 | CVE en el catálogo KEV de CISA: se explota activamente, sea cual sea su severidad |
| P1 | Secreto expuesto, o EPSS de 10 % o más |
| P2 | Severidad crítica o alta |
| P3 | Severidad media |
| P4 | Baja, informativa o indeterminada |

El **nivel de riesgo** de una evaluación es Crítico si hay un P0; Alto si hay un P1 o severidad crítica; Medio si hay severidad alta o media; Bajo en el resto de los casos. Un nivel Bajo no implica ausencia de riesgo.

- **Consulta en línea:** KEV y EPSS los consulta solo el Core, cada 24 horas, con salida limitada por Cilium a `www.cisa.gov` y `api.first.org`. Se desactiva desde Administración. Si no hay red, se usa el último dato guardado y el informe dice de qué fecha es.
- **Hallazgos nuevos:** cada hallazgo se marca como nuevo si no estaba en la evaluación terminada anterior del mismo repositorio.

## Avisos de hallazgos críticos

Cuando una evaluación termina (finalizada o parcial) con hallazgos **críticos**, OMEGA lo avisa. Crítico es lo que sube el nivel de riesgo a Alto o Crítico: prioridad **P0** o **P1**, o severidad **crítica**. Los hallazgos con excepción vigente no cuentan.

- **En la interfaz:** un aviso arriba de todas las pantallas lista las evaluaciones con críticos (repositorio, rama, cantidades por P0, P1 y severidad crítica, y cuántos son nuevos) hasta que alguien con permiso de evaluar lo marca como visto. El lector sin alcance no lo ve, igual que los demás listados.
- **Auditoría:** `aviso.critico` (lo registra OMEGA al detectarlo), `aviso.visto` (quién y cuándo) y `aviso.webhook` (resultado del envío).
- **Webhook opcional:** en **Ajustes → Integraciones → Avisos de hallazgos críticos** se carga una URL HTTPS (Teams, Slack u otra). OMEGA envía un JSON con `text` (lo muestran Slack y Teams) y los datos del aviso: cantidades, repositorio, rama y el enlace a la evaluación si `OMEGA_PUBLIC_HOST` está definido. Nunca código, rutas ni evidencia. Hasta 3 intentos por aviso. La URL suele llevar un token: con la bóveda disponible se guarda cifrada con age (alias reservado `omega-avisos-webhook`, uso `avisos`) y en `settings` queda solo la referencia, así que el respaldo de la base no la contiene; un valor en claro anterior se migra al arrancar el Core. Sin identidad age (Docker local) queda en `settings` en claro y el Core lo avisa al arrancar. No vuelve a la pantalla ni a la auditoría, solo su host. Detalles en [webhook-avisos-boveda.md](seguridad/webhook-avisos-boveda.md).
- **Arranque:** solo se avisan las evaluaciones creadas después de la primera puesta en marcha de esta función, para no inundar con el historial. La detección corre en el Core cada 60 segundos.
- **En el servidor:** el webhook sale desde el Core. Hay que agregar su host a `infra/k8s/omega-system/core-inteligencia-egress.yaml` (reglas DNS y `toFQDNs`), igual que DefectDojo; sin eso el envío queda en `error` y el aviso se sigue viendo en OMEGA.

## DefectDojo

OMEGA envía **todos** los hallazgos normalizados de una evaluación, incluidos los informativos, a la API v2 de DefectDojo (`import-scan`, formato *Generic Findings Import*). El envío es independiente de la aprobación de informes.

- **Mapeo:** tipo de producto configurable → producto «Producto / Componente» del catálogo → engagement «Repo <repositorio>» → un test por evaluación.
- **Datos de cada hallazgo:** id único estable, severidad, prioridad OMEGA, capacidad, motor, archivo y línea, CVE, paquete y versión, remediación y referencias.
- **Modos:**
  - **supervisado:** lo envía un revisor o admin desde el detalle de la evaluación;
  - **automático:** envía las evaluaciones que terminan después de activar el modo, con hasta 3 intentos;
  - **desactivado.**
- **Activación en el entorno de despliegue:**
  1. Crear el token en DefectDojo con el permiso mínimo para importar.
  2. Cargarlo desde la terminal, sin que quede en el historial:

     ```bash
     read -rs DD && kubectl --context ${KUBE_CONTEXT:-$(kubectl config current-context)} -n omega-system create secret generic omega-defectdojo --from-literal=token="$DD"; unset DD
     ```

  3. Agregar el nombre del host de DefectDojo a `infra/k8s/omega-system/core-inteligencia-egress.yaml`, en las reglas DNS y `toFQDNs`.
  4. Reiniciar el Core y cargar la URL y el modo en **Administración → DefectDojo**.
- **Seguimiento:** cada envío queda en el historial de la evaluación y en la auditoría. OMEGA no lleva tickets ni responsables: eso queda en DefectDojo. Sí muestra el plazo de cada hallazgo (vencido, por vencer, en plazo o resuelto), calculado a partir de las evaluaciones del repositorio; ver [Plazos de remediación](../README.md#plazos-de-remediación).

## SSO con Microsoft Entra ID

Flujo OIDC *Authorization Code* con PKCE. El Core es un cliente confidencial.

- **Validación del ID token:** firma RS256 con las claves públicas del tenant (se vuelven a pedir si cambia el `kid`), emisor, audiencia, tenant, vencimiento, `nbf` y nonce. El `state` es de un solo uso y vence a los 10 minutos.
- **Roles:** salen de los *app roles* de la aplicación: `OMEGA.Lector`, `OMEGA.Analista`, `OMEGA.Revisor` y `OMEGA.Admin`. Se toma el mayor y se recalcula en cada ingreso. Sin rol asignado no hay acceso.
- **Cuentas:** se identifican por `oid`. No tienen contraseña en OMEGA. Desactivarlas en OMEGA bloquea el ingreso aunque Entra lo permita.
- **Break-glass:** con SSO activo, el ingreso local solo se acepta para cuentas `admin`. Queda auditado como `sesion.breakglass`.

### Alta en Entra ID

Antes de activar SSO, probá el ingreso de un administrador local de emergencia y mantené abierta esa sesión. Cuando SSO está listo, las demás cuentas locales dejan de poder iniciar sesión con contraseña.

1. En Microsoft Entra ID, registrá una aplicación de un solo directorio. Elegí la plataforma **Web**. Copiá el identificador del directorio (Tenant ID) y el identificador de aplicación (Client ID). Ambos son GUID.
2. Registrá la URI exacta de la tabla según el entorno. Abrí OMEGA desde el mismo origen que usaste para el retorno. Si usás el túnel, entrá por `localhost` desde el inicio, sin alternar con `127.0.0.1`. El navegador debe enviar la cookie de estado en el retorno.
3. Creá los cuatro roles de aplicación indicados arriba con esos valores exactos, habilitados para usuarios y grupos. En **Aplicaciones empresariales**, asigná una cuenta de prueba a `OMEGA.Lector`. El mapeo predeterminado no incluye `auditor`.
4. Generá un secreto de cliente con vencimiento. Usá el **valor** del secreto, no su identificador. Guardalo en el gestor de secretos corporativo y registrá la fecha de rotación.

| Entorno | URL base en OMEGA | URI de redirección Web en Entra |
| --- | --- | --- |
| Túnel local del README | `http://localhost:8085` | `http://localhost:8085/api/oidc/callback` |
| Producción (ejemplo) | `https://omega.empresa.example` | `https://omega.empresa.example/api/oidc/callback` |

En producción, usá el dominio real y el perfil `OMEGA_PROFILE=production`. El proxy debe conservar la ruta y los parámetros del retorno. El Core necesita resolver y acceder a `login.microsoftonline.com` por HTTPS. La [política Cilium](../infra/k8s/omega-system/core-inteligencia-egress.yaml) contempla ese destino. Verificá también el cortafuegos corporativo y la hora del servidor.

### Configuración del Core

El [Deployment](../infra/k8s/omega-system/deployment.yaml) monta la clave `client-secret` del Secret `omega-oidc` en `/run/omega-oidc/client-secret`. El montaje es opcional para permitir el acceso local. Si el equipo de plataforma administra el Secret, pedile que lo aprovisione en `omega-system`.

Para el alta inicial en el entorno de despliegue, ejecutá este bloque en Bash sin trazas de comandos. El valor se lee sin eco y se pasa por entrada estándar. Si el Secret ya existe, rotalo con el procedimiento de la organización.

```bash
(
  set -euo pipefail
  set +x
  read -rsp 'Valor del secreto de cliente: ' CS
  printf '\n'
  test -n "$CS"
  printf '%s' "$CS" | kubectl --context ${KUBE_CONTEXT:-$(kubectl config current-context)} -n omega-system create secret generic omega-oidc --from-file=client-secret=/dev/stdin
)
```

En **Ajustes → Identidad (SSO)**, ingresá los dos GUID y la URL base sin ruta. En producción, el Core fija la URL en `https://` seguido de `OMEGA_PUBLIC_HOST`, incluso si quedó una URL local guardada. Para cambiar el dominio, coordiná la nueva URI con Entra y actualizá el despliegue. Sin dominio configurado, las instalaciones nuevas proponen `http://localhost:8085` para el túnel de laboratorio. Guardá primero con el ingreso desactivado. Recargá los ajustes y compará la URI calculada con la registrada en Entra. Si figura **FALTA SECRETO DEL CLIENTE**, esperá la propagación del volumen y verificá el nombre de la clave y los permisos de lectura del Core. Activá SSO y guardá.

### Prueba de aceptación

1. Consultá `GET /api/oidc/status` en el mismo origen. El campo `enabled` en `true` indica que el Core tiene la configuración mínima. Todavía falta comprobar el intercambio con Microsoft.
2. En una ventana privada, abrí `/v3`, elegí **Ingresar con Microsoft Entra ID** y usá la cuenta de prueba. Confirmá el retorno a `/v3` y el rol `lector`. Revisá el evento `sesion.sso.inicio` en la auditoría.
3. Comprobá que una cuenta sin rol asignado no pueda entrar. Conservá la sesión local de emergencia hasta completar ambas comprobaciones. Si falla el ingreso, desactivá SSO desde esa sesión y revisá la URI, la vigencia del secreto y la asignación de roles.
4. Después de rotar el secreto, repetí el ingreso en una sesión nueva antes de retirar el valor anterior.

Para ejecutar las pruebas locales con respuestas simuladas de Entra desde la raíz del repositorio, usá `python3 -m unittest discover -s tests -p test_sso.py`. La prueba con el directorio real requiere la aplicación registrada y una cuenta asignada.
