# OMEGA v2 · Identidad, roles y aprobación de informes

## Identidad local

OMEGA exige sesión para todo dato y toda acción. Solo quedan abiertos `/salud`, `/api/version` y los archivos de la interfaz, que muestra la pantalla de ingreso.

- **Contraseñas:** PBKDF2-HMAC-SHA256 con sal aleatoria por usuario. Mínimo 12 caracteres.
- **Sesiones:** cookie `omega_sesion` con `HttpOnly` y `SameSite=Strict`. En la base solo queda el hash del token. Vencen a las 8 horas o después de 60 minutos sin uso.
- **Bloqueo:** 5 intentos fallidos bloquean el usuario por 10 minutos. Un usuario inexistente responde igual que una contraseña incorrecta.
- **Cambios en la cuenta:** cambiar el rol, desactivar o restablecer la contraseña cierra todas las sesiones de ese usuario. Siempre tiene que quedar un administrador activo.
- **CSRF:** toda escritura exige la cabecera `X-OMEGA-CSRF: 1` y el mismo origen.

| Rol | Puede |
| --- | --- |
| lector | Consultar tablero, evaluaciones, hallazgos, evidencias, arquitectura e informes |
| analista | Lo anterior, más crear y cancelar evaluaciones, cargar fuentes, administrar el catálogo, editar arquitectura, crear borradores y enviarlos a revisión |
| revisor | Lo anterior, más aprobar, rechazar y publicar informes (SAE) |
| admin | Lo anterior, más administrar usuarios y roles, y consultar la auditoría |

La auditoría (`audit_log`) es de solo agregado: SQLite rechaza por trigger cualquier `UPDATE` o `DELETE`.

### Alta inicial y recuperación

- La primera vez, `ops/omega/bootstrap-cleanbreak.sh` genera una contraseña aleatoria en Ganimede, en `~/.local/share/omega-auth/admin-password` (permisos `0600`), y crea el Secret `omega-auth`. El Core lo monta en solo lectura. El script nunca imprime la contraseña ni la sube a Git.
- El Core crea el usuario `admin` desde ese Secret solo si la base no tiene usuarios. Después la contraseña se cambia desde **Administración → Usuarios y roles**.
- Si se pierde el acceso, desde Ganimede:

  ```bash
  read -rs NUEVA && printf '%s\n' "$NUEVA" | kubectl --context k3d-security-lab -n omega-system \
    exec -i deploy/omega-v2-core -- python3 -m omega_v2.auth restablecer admin; unset NUEVA
  ```

### Usuarios del smoke de despliegue

El smoke de Ganimede crea o reactiva `smoke.analista` y `smoke.revisor`, cada uno con una contraseña aleatoria por corrida que entra por stdin. Los desactiva al terminar. Así el smoke no depende de la contraseña de `admin`.

## Circuito editorial de informes

**Evaluación → Resultados → Borrador → Revisión SAE → Aprobación → Publicación**

1. **Borrador** (analista): congela el Informe Ejecutivo, la Evaluación Técnica o el Plan de Remediación de una evaluación finalizada o parcial. Guarda el contenido JSON canónico con su SHA-256 y numera versiones por evaluación y tipo.
2. **Enviar a revisión** (analista).
3. **Aprobar o rechazar** (revisor), con control de **cuatro ojos**: quien preparó o envió la versión no puede decidirla. Un resultado **parcial** solo se aprueba con una justificación de al menos 20 caracteres. Un rechazo exige motivo.
4. **Publicar** (revisor) una versión aprobada.

SQLite impide por trigger modificar el contenido o la huella, borrar versiones y cambiar una versión publicada o rechazada. Cualquier corrección genera una versión nueva. Los informes publicados se descargan en HTML y PDF con el registro editorial completo (quién, cuándo, justificación y huella). El PDF se genera sin dependencias externas y no lleva metadatos de autor ni de herramienta.

La aprobación editorial es independiente del envío de hallazgos a DefectDojo.

## Límites actuales

- Identidad local, sin OIDC/SSO ni MFA. El modelo de permisos por rol está pensado para pasar a OIDC sin cambios en la API.
- Sin TLS: el acceso sigue siendo por port-forward en loopback. Con HTTPS hay que definir `OMEGA_COOKIE_SECURE=1`.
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

## DefectDojo

OMEGA envía **todos** los hallazgos normalizados de una evaluación, incluidos los informativos, a la API v2 de DefectDojo (`import-scan`, formato *Generic Findings Import*). El envío es independiente de la aprobación editorial.

- **Mapeo:** tipo de producto configurable → producto «Producto / Componente» del catálogo → engagement «Repo <repositorio>» → un test por evaluación.
- **Datos de cada hallazgo:** id único estable, severidad, prioridad OMEGA, capacidad, motor, archivo y línea, CVE, paquete y versión, remediación y referencias.
- **Modos:**
  - **supervisado:** lo envía un revisor o admin desde el detalle de la evaluación;
  - **automático:** envía las evaluaciones que terminan después de activar el modo, con hasta 3 intentos;
  - **desactivado.**
- **Activación en Ganimede:**
  1. Crear el token en DefectDojo con el permiso mínimo para importar.
  2. Cargarlo desde la terminal, sin que quede en el historial:

     ```bash
     read -rs DD && kubectl --context k3d-security-lab -n omega-system create secret generic omega-defectdojo --from-literal=token="$DD"; unset DD
     ```

  3. Agregar el nombre del host de DefectDojo a `infra/k8s/omega-system/core-inteligencia-egress.yaml`, en las reglas DNS y `toFQDNs`.
  4. Reiniciar el Core y cargar la URL y el modo en **Administración → DefectDojo**.
- **Seguimiento:** cada envío queda en el historial de la evaluación y en la auditoría. OMEGA no duplica el seguimiento de remediación, tickets ni SLA: eso queda en DefectDojo.

## SSO con Microsoft Entra ID

Flujo OIDC *Authorization Code* con PKCE. El Core es un cliente confidencial.

- **Validación del ID token:** firma RS256 con las claves públicas del tenant (se vuelven a pedir si cambia el `kid`), emisor, audiencia, tenant, vencimiento, `nbf` y nonce. El `state` es de un solo uso y vence a los 10 minutos.
- **Roles:** salen de los *app roles* de la aplicación: `OMEGA.Lector`, `OMEGA.Analista`, `OMEGA.Revisor` y `OMEGA.Admin`. Se toma el mayor y se recalcula en cada ingreso. Sin rol asignado no hay acceso.
- **Cuentas:** se identifican por `oid`. No tienen contraseña en OMEGA. Desactivarlas en OMEGA bloquea el ingreso aunque Entra lo permita.
- **Break-glass:** con SSO activo, el ingreso local solo se acepta para cuentas `admin`. Queda auditado como `sesion.breakglass`.

### Alta en Entra ID

1. Registrar una aplicación web con la URI de redirección `http://localhost:8082/api/oidc/callback`, o la que muestre **Administración → SSO**.
2. Crear los cuatro app roles y asignarlos a usuarios o grupos.
3. Crear un secreto de cliente y cargarlo en Ganimede:

   ```bash
   read -rs CS && kubectl --context k3d-security-lab -n omega-system create secret generic omega-oidc --from-literal=client-secret="$CS"; unset CS
   kubectl --context k3d-security-lab -n omega-system rollout restart deploy/omega-v2-core
   ```

4. En **Administración → SSO**, cargar el tenant ID y el client ID y activarlo.

**Red:** la salida del Core a `login.microsoftonline.com` ya está permitida en la política Cilium.
