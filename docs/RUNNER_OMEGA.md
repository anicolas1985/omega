# Runner propio `omega` (behemoth)

Algunos jobs necesitan llegar al clúster y corren solo en el runner self-hosted `[self-hosted, linux, omega]` del nodo `behemoth`:

| Workflow | Job | Qué pasa si el runner no está |
|---|---|---|
| `omega-ci-cd.yml` | `cadena`, `desplegar` | main no se sincroniza ni se verifica en el clúster |
| `omega-ci-cd.yml` | `smoke-desa` | la imagen de desa no se prueba; `smoke-desa-vigia` cancela la corrida a los 30 min |
| `omega-full-test.yml`, `omega-carga.yml`, `omega-resiliencia.yml` | pruebas largas | no corren |
| `omega-respaldo.yml` | respaldo y prueba de restauración | no hay respaldo probado |

## Cómo me entero

- `omega · operación: vigía del runner propio` corre cada 30 min y queda en rojo si un job del runner lleva más de 30 min en cola. GitHub manda el aviso por correo a quien editó el workflow por última vez.
- En GitHub: **Settings → Actions → Runners** muestra `omega` como *Offline*.

## Qué revisar en behemoth

```bash
# Servicio del runner (el nombre exacto sale del primer comando)
systemctl list-units 'actions.runner.*'
sudo systemctl status 'actions.runner.*'
journalctl -u 'actions.runner.*' --since '1 hour ago'

# Reiniciarlo
sudo systemctl restart 'actions.runner.*'

# Disco: un nodo lleno deja al runner sin poder bajar acciones ni imágenes
df -h / /var/lib
```

Si el runner perdió el registro (token vencido o runner borrado en GitHub), hay que volver a registrarlo: en **Settings → Actions → Runners → New self-hosted runner** se genera el token, y en la carpeta del runner se corre `./config.sh remove` y después `./config.sh --url https://github.com/<owner>/<repo> --token <token> --labels omega`, como el mismo usuario Linux que corre `ops/instalar.sh`.

## Mientras el runner no vuelve

- **Desplegar a mano** lo que ya está en git: `ops/omega/actualizar-desa.sh` o `ops/omega/actualizar-main.sh` desde el servidor (ver README, «Actualizar el servidor a mano después de un `git pull`»).
- **Pase a main sin smoke:** solo con decisión explícita, y dejando registro de riesgos y verificación, como en el issue #432.
- Los jobs en cola se pueden cancelar desde la corrida en GitHub. Cuando el runner vuelva, relanzar la última corrida de desa o de main.
