# ASVS 5.0 L1/L2: relevamiento requisito por requisito y brechas

Relevamiento del 19/12/2026 sobre la rama `desa`. La matriz completa, con nota y evidencia por requisito, está en [asvs-l2-requisitos.csv](asvs-l2-requisitos.csv). Cubre los 253 requisitos de nivel 1 y 2 de OWASP ASVS 5.0.0, tomados del CSV oficial del repositorio OWASP/ASVS. `tests/test_asvs_requisitos.py` verifica que estén todos, que cada estado tenga nota, que la evidencia citada exista y que este resumen coincida con la matriz.

Es una autoevaluación del equipo, igual que el resto de esta carpeta. «Sin verificar» quiere decir que no se pudo confirmar ni descartar con el código y las pruebas: no es lo mismo que cubierto.

## Resumen

| Estado | Requisitos |
| --- | --- |
| Cubierto | 133 |
| Parcial | 37 |
| Pendiente | 8 |
| Sin verificar | 8 |
| Organizacional | 8 |
| No aplica | 59 |

La tabla por capítulo de [asvs-l2.md](asvs-l2.md) sigue siendo el resumen corto; esta página y la matriz son el detalle.

## Cerrado en este relevamiento

| Requisito | Qué se hizo |
| --- | --- |
| V3.3.1, V3.3.3 | Con `OMEGA_COOKIE_SECURE=1` la cookie de sesión se llama `__Host-omega_sesion`; el state de OIDC usa `__Secure-` con HTTPS. Una cookie sin prefijo no se acepta en ese modo. |
| V6.2.4 | Se rechazan las 3000 contraseñas filtradas más frecuentes que cumplen la política (`omega/contrasenas_comunes.txt`), además de la lista propia. |
| V14.3.1 | Al salir, el Core manda `Clear-Site-Data: "cache", "storage"`. |
| V1.2.4, V1.2.5, V1.3.2, V1.5.1, V1.5.2 | Guardias estáticas en pruebas: sin `shell=True`, `os.system`, `eval`, `pickle`, XML ni SQL armado fuera de los lugares revisados. |
| V7.1.2 | Documentado el comportamiento de sesiones simultáneas. |
| V11.1.2 | Inventario criptográfico de OMEGA: [criptografia-omega.md](criptografia-omega.md). |
| V15.1.1 | Plazos de actualización de componentes propios en el [índice](README.md#plazos-de-actualización-de-componentes-propios). |

## Brechas abiertas

### Pendientes

| Requisito | Nivel | Qué falta |
| --- | --- | --- |
| V2.1.2 | L2 | Falta documentar reglas de consistencia entre campos combinados. |
| V5.4.3 | L2 | Los ZIP no pasan por antivirus. Los motores no ejecutan el código, pero no hay escaneo de malware. |
| V6.5.2 | L2 | Los códigos de recuperación tienen 40 bits y se guardan con SHA-256 sin sal; ASVS pide hash de contraseñas con sal por debajo de 112 bits. |
| V7.5.2 | L2 | El usuario no puede ver ni cerrar sus sesiones activas. |
| V11.1.1 | L2 | Falta una política de gestión de claves (Secrets, TOTP, tokens) con su ciclo de vida. |
| V11.3.3 | L2 | El secreto TOTP se guarda en claro (pendiente P1); no hay cifrado autenticado. |
| V12.3.3 | L2 | Core y Worker no usan TLS entre sí dentro del clúster. |
| V12.3.4 | L2 | Sin certificados internos (ver V12.3.3). |

### Sin verificar

| Requisito | Nivel | Qué revisar |
| --- | --- | --- |
| V1.1.1 | L2 | Entradas JSON y ZIP se decodifican una vez en el borde; sin revisión formal de doble decodificación. |
| V1.2.9 | L2 | Hay expresiones regulares armadas con texto de búsqueda; falta revisar que todas usen re.escape. |
| V1.3.10 | L2 | Uso de format() con texto controlado; falta revisión sistemática. |
| V2.2.3 | L2 | Sin revisión de reglas de combinación de datos. |
| V6.8.4 | L2 | No se verifica acr/amr del id_token; la exigencia de MFA queda en Entra ID. |
| V15.2.1 | L1 | Hay que contrastar el último escaneo de la imagen en CI con los plazos de V15.1.1. |
| V15.3.5 | L2 | Sin revisión sistemática de comparaciones laxas en JavaScript. |
| V15.3.6 | L2 | Sin revisión de contaminación de prototipos en la interfaz. |

### Organizacionales

| Requisito | Nivel | Quién lo resuelve |
| --- | --- | --- |
| V3.5.4 | L2 | El Core se publica en su propio host; lo define el Ingress de la organización. |
| V4.1.2 | L2 | La redirección HTTP→HTTPS la hace el Ingress. |
| V4.2.1 | L2 | Lo resuelven el Ingress y http.server; sin prueba de smuggling. |
| V6.4.4 | L2 | La verificación de identidad al reponer un factor es un procedimiento de la organización. |
| V12.1.1 | L1 | Versiones de TLS hacia el usuario las fija el Ingress; salientes con ssl por defecto de Python. |
| V12.1.2 | L2 | Suites del Ingress. |
| V12.2.2 | L1 | Certificado público del Ingress. |
| V16.4.3 | L2 | El reenvío al SIEM lo hace el recolector del clúster (pendiente P4). |

Los 37 requisitos en estado Parcial están en la matriz con el límite de cada uno. Los que más pesan: anti-automatización general de la API (V2.4.1), recuperación de cuenta solo por administrador (V6.4.3), MFA no obligatorio para cuentas locales (V6.3.3), cierre de sesiones por el administrador (V7.4.5), TLS dentro del clúster (V12.3.1) y validación del cuerpo contra el esquema en tiempo de ejecución (V15.3.3).

## Lo que requiere decisión o el servidor real

- **V11.3.3 y V11.1.1 (P1):** cifrar la semilla TOTP con una clave fuera de la base (KMS o Secret) y fijar la rotación de claves. Necesita una clave en el clúster; la biblioteca estándar de Python no trae cifrado autenticado, así que hay que sumar una dependencia o un servicio.
- **V6.5.2:** elegir entre códigos de recuperación de 112 bits o más (más largos para el usuario) o guardarlos con PBKDF2 y sal (más lento al validar).
- **V12.3.3 y V12.3.4:** TLS entre Core y Worker, con certificados internos o una malla de servicios.
- **V5.4.3:** antivirus sobre los ZIP subidos, si la organización lo exige (por ejemplo ClamAV como motor más).
- **V15.2.1:** contrastar el último escaneo de la imagen en CI con los plazos de actualización.
- **Al desplegar:** con `OMEGA_COOKIE_SECURE=1` la cookie cambia de nombre y las sesiones abiertas se cierran una vez.
