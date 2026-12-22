# Webhook de avisos en la bóveda

La URL del webhook de avisos suele llevar un token (Slack, Teams). Antes estaba en `settings.avisos_webhook` en texto claro, y por lo tanto también en el respaldo de la base (`tar.gz` sin cifrar). Es el hallazgo H1 de [inventario-datos-bd.md](inventario-datos-bd.md).

## Diseño

- La URL se guarda en la bóveda (`omega/boveda.py`, cifrada con age) con el alias reservado `omega-avisos-webhook`, `kind` `generic` y `source_match` `avisos`.
- `settings.avisos_webhook` guarda solo `boveda:omega-avisos-webhook`.
- `kind` `generic` evita ampliar la lista de kinds de la API. El valor `avisos` de `source_match` es de uso interno: `boveda.valor()` solo entrega un alias `avisos` a quien lo pide con `uso="avisos"`. Por eso no sirve para fuentes git, curls ni promoción, y un alias `*` de otro nombre tampoco lo alcanza.
- La API de la bóveda no crea, rota ni borra ese alias ni acepta el uso `avisos`. El webhook se gestiona solo desde Ajustes > Avisos.
- Zero-read: la respuesta de `/api/settings/avisos` sigue trayendo solo el host y ahora `en_boveda`.

## Modos de falla

| Situación | Resultado |
|---|---|
| Bóveda e identidad disponibles | Guardar escribe en la bóveda, comprueba que se lee y recién entonces actualiza `settings`. |
| Valor en claro anterior | Se migra al arrancar el Core. Si falla algo, `settings` queda como estaba y el log de arranque lo dice (no el SIEM). Es idempotente. |
| Tras migrar o guardar | Se sobrescribe lo borrado en SQLite (`secure_delete`) y se trunca el WAL, para que la URL no quede en páginas libres. |
| Sin bóveda (Docker local) | La URL queda en claro en `settings`; el Core avisa al arrancar y al guardar. |
| Referencia en `settings` y bóveda ilegible | Falla cerrada: no se envía nada, no se usa otra URL, no se cuenta el intento y el error (sin datos sensibles) va al log. Guardar otra URL responde 503: nunca se baja a texto claro. |
| Quitar el webhook | Borra la entrada de la bóveda y la referencia. Si la bóveda no está disponible, limpia `settings` y avisa en el log. |

## Operación

El webhook depende de la identidad age del entorno. Si se pierde, los avisos dejan de enviarse hasta volver a cargar el webhook. El respaldo de la base no contiene la URL; el de `pvc-secrets` la contiene cifrada.
