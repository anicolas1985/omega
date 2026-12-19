# Verificación local de acceso al Core

Esta matriz cubre la API de OMEGA. Los controles de una aplicación analizada por OMEGA requieren su propia evidencia.

| Evidencia | Control comprobado | Referencias |
| --- | --- | --- |
| `tests/test_politica_acceso_api.py` | Lista explícita de excepciones por método y patrón. Las cinco operaciones de sesión propia exigen identidad dentro del handler. Un nuevo acceso público requiere revisión incluso si se regenera la foto. | OWASP Top 10 2025 A01 y A07, ASVS V4 y V6 |
| `tests/test_politica_acceso_api.py` | Rechazo por permiso faltante, por cambio de clave pendiente incluso para admin, y por origen ajeno en POST de navegador con cabecera CSRF presente. | A01 y A07, V4, V7 y V8 |
| `tests/test_rutas_api.py` y `tests/rutas_muestra.py` | Cobertura de la tabla de rutas por HTTP local con datos temporales. Incluye credenciales internas, token de CI inválido, anónimo, roles y lector acotado. | A01, V4 y V8 |
| `tests/test_auth_endurecida.py`, `tests/test_seguridad_servidor.py` y `tests/test_alcance_lector_api.py` | Expiración de sesiones, autenticación, auditoría de denegaciones y alcance por recurso. | A01, A07 y A09, V6, V7, V8 y V16 |

Desde la raíz del repositorio se puede reproducir la verificación sin clúster ni bases de vulnerabilidades.

```sh
PYTHONPATH=tests python3 -m unittest test_politica_acceso_api test_rutas_api test_auth_endurecida test_seguridad_servidor test_alcance_lector_api
```

La suite de CI descubre estos casos con `unittest`. El despacho local usa identidades sintéticas y la prueba HTTP contrasta observaciones con la referencia de acceso guardada. Revisar los permisos y las excepciones antes de aceptar cualquier diferencia. La prueba no verifica la configuración de un proxy desplegado ni certifica cumplimiento completo de [OWASP](owasp-top-10-2025.md) o [ASVS](asvs-l2.md).
