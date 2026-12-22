# Inventario criptográfico de OMEGA

Qué algoritmos, claves y certificados usa OMEGA mismo (no las aplicaciones que analiza). Responde a ASVS 5.0 V11.1.2. Actualizalo cuando cambie `omega/auth.py`, `omega/oidc.py`, `omega/destinos.py` o los Secrets de `infra/k8s/omega-system/deployment.yaml`.

## Algoritmos

| Uso | Algoritmo y parámetros | Dónde |
| --- | --- | --- |
| Contraseñas locales | PBKDF2-HMAC-SHA-256, 600000 iteraciones, sal de 16 bytes, rehash al ingresar si cambian las iteraciones | `omega/auth.py` (`_hash`) |
| Tokens de sesión | 32 bytes de `secrets.token_urlsafe`; en la base solo el SHA-256 | `omega/auth.py` (`open_session`, `_token_hash`) |
| TOTP | HMAC-SHA-1 según RFC 6238, 6 dígitos, paso de 30 s, semilla de 20 bytes de `secrets` | `omega/auth.py` (`hotp`, `iniciar_mfa`), `omega/totp_secreto.py` |
| Códigos de recuperación | 40 bits de `secrets.token_hex`, guardados como SHA-256 (brecha V6.5.2) | `omega/auth.py` |
| ID token de Entra ID | Verificación RS256 con las claves del JWKS del tenant | `omega/oidc.py` |
| Integridad de evidencia | SHA-256 de cada artefacto de motor | `omega/data.py` |
| Firmas de imágenes de terceros | cosign, verificado contra `ops/omega/firmas.json` | `ops/omega/verificar_firmas.py` |
| Bóveda de secretos (§3 de la especificación v1) | age 1.2.1: X25519 para la clave del archivo y ChaCha20-Poly1305 para el contenido; un archivo y una identidad por entorno | `omega/boveda.py`, `pvc-secrets/omega-secrets.enc` |
| TLS saliente | `ssl` de Python con validación de certificado y anti-SSRF | `omega/destinos.py` |
| TLS hacia el usuario | Lo termina el Ingress de la organización | Fuera de OMEGA |

Todo sale de la biblioteca estándar (`hashlib`, `hmac`, `secrets`, `ssl`), salvo la bóveda y el secreto TOTP, que cifran con el binario `age` fijado por SHA-256 en la imagen. El texto plano pasa a `age` por tuberías y nunca toca el disco.

## Claves y secretos

| Secreto | Para qué | Dónde vive |
| --- | --- | --- |
| `omega-auth` | Contraseña inicial del administrador | Secret montado como archivo |
| `omega-oidc` | Secreto de cliente de Entra ID | Secret montado como archivo |
| `omega-defectdojo` | Token de la API de DefectDojo | Secret montado como archivo |
| `omega-boveda-clave` | Identidad age de la bóveda de ese entorno (clave `identidad`) | Secret montado como archivo, solo en el Core |
| `omega-dojo-ca` | CA interna de DefectDojo, si la hay | Secret montado como archivo |
| URL del webhook de avisos | Puede llevar un token (Slack, Teams) | Entrada `omega-avisos-webhook` de la bóveda; en `settings` solo `boveda:<alias>`. En claro solo sin identidad montada. Ver [webhook-avisos-boveda.md](webhook-avisos-boveda.md) |
| Semillas TOTP | Segundo factor de cada usuario local | Tabla `users` de SQLite, cifradas con age (`age-v1:`) y la identidad de la bóveda; en claro solo sin identidad montada (Docker local). Ver [totp-cifrado.md](totp-cifrado.md) |

La política de ciclo de vida de estas claves (rotación, revocación y destrucción) es una brecha abierta: ver [asvs-l2-brechas.md](asvs-l2-brechas.md).

## Alta de la bóveda en un entorno

Una vez por entorno, con una identidad distinta en `omega-system` (prod) y `omega-system-desa` (desa):

```bash
age-keygen -o identidad            # imprime la clave pública; la identidad no sale de este equipo
kubectl -n omega-system create secret generic omega-boveda-clave --from-file=identidad=identidad
shred -u identidad
```

Rotar la identidad exige descifrar con la vieja y volver a cifrar con la nueva. Para los secretos TOTP está `ops/omega/rotar-totp.py` ([totp-cifrado.md](totp-cifrado.md)); la bóveda de secretos se recifra a mano. La misma identidad cifra ambos, así que se rota para los dos a la vez.
