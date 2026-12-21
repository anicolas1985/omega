# Cifrado del secreto TOTP, recuperación y rotación

El secreto TOTP de cada usuario local (`users.totp_secret`) se guarda cifrado con `age`, con la **misma identidad** que la bóveda de secretos (`OMEGA_BOVEDA_IDENTIDAD`, por defecto `/run/omega-boveda-clave/identidad`, Secret `omega-boveda-clave`). Es la respuesta al pendiente P1 de [README.md](README.md). El código está en `omega/totp_secreto.py` y `omega/auth.py`.

## Formato

`age-v1:` seguido del archivo binario de `age` en base64, en una sola línea. Un secreto en claro es base32 y no puede contener «:», así que el prefijo distingue los dos formatos. El prefijo lleva versión: un cambio de formato futuro usa otro prefijo y convive con este.

- Se **cifra** con el destinatario público (`age-keygen -y`): al guardar no se pasa la clave privada a ningún subproceso.
- Se **descifra** con `age --decrypt -i <identidad>` solo al verificar un código (unos milisegundos por ingreso).
- El texto plano solo pasa por stdin y stdout de `age`. No va en argumentos, archivos temporales, logs, errores, auditoría ni respuestas. El usuario lo ve una sola vez, al iniciar el alta (el QR o la clave para la app autenticadora).

## Cuándo se cifra

- **Alta de MFA** (`/api/session/mfa/setup`): el secreto pendiente ya se guarda cifrado.
- **Migración al ingresar:** un usuario con el secreto en claro que ingresa con un código válido (o confirma el alta) queda con el secreto cifrado. Es un solo `UPDATE` junto con el contador anti-reutilización, así que es atómico e idempotente. Si no se puede cifrar, el ingreso sigue y el secreto queda como estaba.
- **Baja de MFA** (propia o reinicio por un administrador): la fila queda con `totp_secret` nulo; no necesita la identidad.

## Modos de falla

| Situación | Comportamiento |
| --- | --- |
| Sin identidad montada o sin `age`, y **sin** secretos cifrados (Docker local, que no monta la identidad) | Se mantiene el texto claro. Al arrancar, el Core avisa en su log: `OMEGA auth: AVISO el secreto TOTP se guarda en CLARO`. |
| Sin identidad, **con** secretos cifrados | No se dan de alta MFA nuevos (mensaje genérico; no se mezclan formatos). Los usuarios con secreto cifrado no validan el código TOTP y el ingreso se rechaza con el mensaje de siempre. El log del Core dice `ERROR` al arrancar y la causa interna (sin datos sensibles) en cada intento. |
| Identidad rotada, distinta o dato corrupto | Igual que la fila anterior: falla cerrada. **Nunca** se degrada a texto claro ni se reescribe el valor. |

Estos avisos van al log del Core (stdout y stderr), no al log de seguridad del SIEM.

## Recuperación si se pierde la identidad

El usuario no queda bloqueado sin salida, porque los recursos no dependen de la identidad:

1. **Código de recuperación** del usuario (se guardan hasheados con SHA-256, de un solo uso): permite ingresar y desactivar el MFA con `/api/session/mfa/disable`, y volver a darlo de alta con la identidad nueva.
2. **Un administrador reinicia el MFA** del usuario con `POST /api/users/{usuario}` y `{"mfa": false}`. Borra el secreto y los códigos.
3. **Cuenta de emergencia `admin` local:** sin MFA activo entra con la contraseña. Si tiene MFA activo y perdió la identidad y los códigos, queda el acceso a la base: `UPDATE users SET totp_secret=NULL,totp_enabled=0,totp_last=0,recovery='[]' WHERE username='admin'` con el Core detenido, y con respaldo previo.

Si la identidad se perdió para siempre, hay que reiniciar el MFA de cada usuario con secreto cifrado y volver a emitir la identidad de la bóveda (con lo cual los secretos de la bóveda también se vuelven a cargar). Ver [criptografia-omega.md](criptografia-omega.md).

## Respaldo y restauración

Los secretos cifrados solo sirven con la identidad que los cifró. El respaldo de la base (`omega/respaldo.py`, `ops/omega/respaldar-estado.sh`) **no incluye** la identidad, a propósito: guardarla junto con la base anularía el cifrado. Hay que respaldar la identidad aparte (otro lugar, otro control de acceso, protegida) y restaurar ambas para que el MFA siga funcionando. Una base restaurada sin su identidad deja a esos usuarios en el caso de «identidad perdida» de arriba.

## Rotación de la identidad

1. Generar la identidad nueva (`age-keygen -o identidad-nueva`) y hacer un respaldo de la base y de la identidad vigente.
2. Comprobar sin cambiar nada (con `OMEGA_DATA` apuntando a la base): `python3 ops/omega/rotar-totp.py --vieja identidad-vieja --nueva identidad-nueva`.
3. Con el Core detenido o en horario tranquilo, aplicar: el mismo comando con `--aplicar`. Es una sola transacción: se rotan todos los secretos o ninguno, y verifica que la identidad nueva descifre lo que cifró. No imprime secretos.
4. Montar la identidad nueva en el Secret `omega-boveda-clave` y reiniciar el Core. Rotar así la identidad también exige recifrar la bóveda de secretos (`omega-secrets.enc`), que esta herramienta no toca.
5. Guardar el respaldo de la identidad nueva y destruir la vieja cuando ya no haya respaldos de la base que la necesiten.

Los secretos que seguían en claro no se tocan: se cifran solos cuando cada usuario ingresa.
