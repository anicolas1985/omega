# Eventos de seguridad y alertas para el SIEM

OMEGA escribe cada evento de seguridad como **una línea JSON en stdout**, además del registro append-only `audit_log` en SQLite. En Kubernetes, el recolector de logs del clúster (por ejemplo Fluent Bit o Vector) debe leer los registros del contenedor del Core y reenviarlos. El reenvío y las reglas no vienen desplegados (pendiente P4).

Los eventos nunca incluyen contraseñas, tokens, cookies ni códigos. Implementación: `omega/auth.py` (`evento_seguridad`, `audit`) y `omega/api.py` (`denegar`). Prueba: `tests/test_seguridad_servidor.py` (`test_login_fallido_ok_y_bloqueo_salen_en_json_sin_secretos`, `test_denegacion_de_acceso_por_api`).

## Formato

Campos comunes: `ts` (UTC), `tipo` (siempre `seguridad`) y `evento`.

Eventos que salen de la auditoría (`omega/auth.py`): `actor`, `recurso`, `detalle`.

```json
{"ts":"2026-01-15T14:03:22+00:00","tipo":"seguridad","evento":"sesion.fallida","actor":"ana","recurso":"login","detalle":"credencial inválida ip=203.0.113.9"}
```

Denegaciones de la API (`omega/api.py`): `motivo`, `estado`, `usuario`, `ip`, `metodo`, `ruta`.

```json
{"ts":"2026-01-15T14:05:01+00:00","tipo":"seguridad","evento":"acceso.denegado","motivo":"sin_sesion","estado":401,"usuario":"-","ip":"203.0.113.9","metodo":"GET","ruta":"/api/users"}
```

Valores de `motivo` actuales: `sin_sesion`, `rol_sin_permiso`, `csrf`, `origen`, `credencial_interna_invalida`, `token_ci_invalido` y los de cambio de contraseña obligatorio y de alcance (ver `omega/api.py`, función `denegar`).

Corte por socket lento: `evento` = `socket.timeout`, con `ip` y `metodo`.

## Catálogo de eventos

| Evento | Cuándo se emite | Campos útiles |
| --- | --- | --- |
| `sesion.inicio`, `sesion.cierre` | Ingreso correcto y cierre de sesión | `actor` |
| `sesion.fallida` | Credencial inválida, cuenta inactiva, cuenta SSO por vía local | `actor`, `detalle` (incluye `ip=`) |
| `sesion.bloqueada` | Usuario bloqueado (5 fallos, 10 minutos) o IP bloqueada (20 fallos) | `actor`, `detalle` |
| `sesion.breakglass` | Ingreso local de un administrador con SSO activo (reemplaza a `sesion.inicio`) | `actor` |
| `sesion.sso.inicio` | Inicio de ingreso por Entra ID | `actor` |
| `mfa.alta`, `mfa.baja` | Activación y desactivación de TOTP | `actor`, `recurso` |
| `mfa.fallida` | Baja de MFA con contraseña o código incorrectos | `actor` |
| `mfa.recuperacion` | Uso de un código de recuperación | `actor` |
| `usuario.alta`, `usuario.cambio`, `usuario.cambio_clave` | Altas y cambios de usuarios, roles o contraseña | `actor`, `recurso`, `detalle` |
| `alcance.lector` | Cambio del alcance de un lector | `actor`, `recurso` |
| `ajustes.sso`, `ajustes.token` | Cambios de SSO o de tokens de integración | `actor` |
| `acceso.denegado` | 401 o 403 de la API | `motivo`, `estado`, `ip`, `ruta` |
| `socket.timeout` | Cliente colgado cortado por el timeout | `ip`, `metodo` |

Los eventos `ajustes.almacenamiento`, `ajustes.controles`, `ajustes.defectdojo`, `ajustes.git` y `ajustes.inteligencia` quedan solo en `audit_log`, no en stdout.

## Reglas sugeridas

Los umbrales son puntos de partida. Ajustalos con el tráfico real.

| Alerta | Condición | Severidad |
| --- | --- | --- |
| Fuerza bruta desde una IP | 10 o más `sesion.fallida` o `sesion.bloqueada` con la misma `ip` en 10 minutos | Alta |
| Posible relleno de credenciales | 5 o más usuarios distintos con `sesion.fallida` desde una misma `ip` en 10 minutos | Alta |
| Cuenta bloqueada de un administrador | `sesion.bloqueada` sobre un usuario con rol admin | Media |
| Ingreso de emergencia | Cualquier `sesion.breakglass` | Alta |
| Cambio de MFA | `mfa.baja` o `mfa.recuperacion` | Media |
| Cambio de privilegios | `usuario.alta` o `usuario.cambio` con cambio de rol, `alcance.lector` | Media |
| Cambio de SSO o tokens | `ajustes.sso` o `ajustes.token` | Alta |
| Barrido de rutas | 20 o más `acceso.denegado` con la misma `ip` en 5 minutos | Media |
| Usuario que prueba permisos | 5 o más `acceso.denegado` con `motivo` = `rol_sin_permiso` para un mismo `usuario` en 10 minutos | Media |
| Clientes lentos | 10 o más `socket.timeout` con la misma `ip` en 5 minutos | Baja |

Ejemplo de consulta (formato LogQL, adaptalo a tu motor):

```
sum by (ip) (count_over_time({app="omega-v2-core"} | json | evento="acceso.denegado" [5m])) >= 20
```
