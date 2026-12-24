# Runner propio `omega` (behemoth)

Algunos jobs necesitan llegar al clúster y corren solo en el runner self-hosted `[self-hosted, linux, omega]` del nodo `behemoth`:

| Workflow | Job | Qué pasa si el runner no está |
|---|---|---|
| `omega-ci-cd.yml` | `cadena`, `desplegar` | main no se sincroniza ni se verifica en el clúster |
| `omega-ci-cd.yml` | `smoke-desa` | la imagen de desa no se prueba; `smoke-desa-vigia` cancela la corrida a los 30 min (alternativa: [smoke efímero](#smoke-efímero-alternativa-sin-runner-propio)) |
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

## Smoke efímero: alternativa sin runner propio

`omega-smoke-efimero.yml` prueba el digest propuesto en desa dentro de un clúster [kind](https://kind.sigs.k8s.io/) desechable, en un runner `ubuntu-24.04` alojado (gratis en repositorios públicos). Registra el estado de commit **`omega/smoke-efimero`**, distinto de `omega/smoke-desa`: el efímero nunca escribe el contexto del smoke real.

### Cómo funciona
1. `omega-ci-cd.yml` lanza el workflow (job `lanzar-smoke-efimero`) cuando `publicar` propone un digest sin smoke verde. Es una corrida aparte, con su propio grupo de concurrencia por digest: no retiene la cola de desa y sobrevive a la cancelación que hace `smoke-desa-vigia`.
2. Instala kind `v0.33.0` y kubectl `v1.35.8` por versión y SHA-256 (`.github/actions/kind`), y levanta un nodo con la imagen `kindest/node:v1.35.8` fijada por digest (`ops/omega/kind-efimero.yaml`).
3. Aplica `infra/overlays/desa/omega-desa.yaml` con el **digest exacto** de omega-backend (`ops/omega/manifiestos-efimero.py`), crea al vuelo `omega-auth` (contraseña aleatoria) y `omega-registry` (GITHUB_TOKEN con `packages: read`; los Jobs de motores bajan su imagen por digest de GHCR con ese secreto).
4. Corre `ops/omega/smoke-cleanbreak.sh` con `OMEGA_TARGET=desa` y el perfil `efimero` de `smoke-plan.py`.
5. Siempre sube el artefacto `omega-smoke-efimero-diagnostico` (eventos, `describe` y logs de cada Pod, seguimiento cada 20 s de los Jobs de motores, uso de disco y memoria). Registra el estado de commit solo si el smoke llegó a correr: un job cancelado no deja registro.

### Qué cubre
- El Core y el Worker del digest exacto arrancan con los manifiestos reales de desa: Deployments, RBAC, cuotas, PVC, Pod Security `restricted` y las `ValidatingAdmissionPolicy` de los Jobs.
- Interfaz `/v3`, sesión y 401 sin sesión, catálogo, versión y backlog (`interfaz`, `sesion`, `api`).
- Una evaluación real: el Worker crea los Jobs `prepare`, `scan` y `collect` en `omega-exec-desa` con el motor `gitleaks` por digest de `omega/extended_lock.json`, y se verifican artefactos, comando, imagen por digest y UID 10001.

### Qué sustituye kind y qué no cubre
| Desa real | En el efímero | Consecuencia |
|---|---|---|
| Cilium (`CiliumNetworkPolicy`) | se descartan | no prueba el aislamiento de red de los motores; el paso `red` del smoke no corre |
| `NetworkPolicy` (default-deny y excepciones) | se descartan | no prueba las reglas de red entre Core, Worker y Jobs |
| Traefik (`Ingress`, entrypoint `desa`) | se descarta; el smoke entra por port-forward como siempre | no prueba el enrutamiento ni el TLS |
| Webhook cosign / firmas en admisión | no existe en el overlay ni en kind | no prueba la verificación de firmas en el clúster (`verificar_firmas.py` sigue en `probar`) |
| Argo CD | `kubectl apply` directo | no prueba la sincronización GitOps |
| PVC de producción | StorageClass `local-path` de kind | no prueba el volumen real ni la persistencia entre despliegues |
| Salida a KEV/EPSS, GitLab y DefectDojo | sin salida limitada; `OMEGA_INTELIGENCIA_FONDO=0` | no prueba la red hacia GitLab ni DefectDojo ni la inteligencia en línea |
| Bases offline de motores | no se montan | solo el motor `gitleaks`, que no las usa; no prueba motores con bases |

Con kind solo corre un motor (`gitleaks`) para entrar en los ~14 GB de disco y 16 GB de RAM del runner alojado. La primera corrida real mide el tamaño de las imágenes (se imprime en el paso «Acceso a las imágenes en GHCR») y el tiempo de cada etapa (`tiempos.csv` del artefacto); si sobra margen, el perfil `efimero` de `ops/omega/smoke-plan.py` admite más motores.

### Requisito: acceso a las imágenes
`GITHUB_TOKEN` solo lee un paquete de GHCR si el paquete es público o tiene este repositorio en *Package settings → Manage Actions access* con rol *Read*. Si el paso «Acceso a las imágenes en GHCR» falla con `unauthorized`, revisar eso en `omega-backend` y `omega-v2-gitleaks`.

### Activar y desactivar la aprobación
Por defecto el efímero solo deja evidencia: un digest se aprueba únicamente con `omega/smoke-desa` verde, como antes.

```bash
# Activar: omega/smoke-efimero verde también aprueba el digest (decisión explícita del dueño)
gh variable set OMEGA_SMOKE_ALTERNATIVO --body efimero
# Desactivar: vuelve a exigir solo omega/smoke-desa
gh variable delete OMEGA_SMOKE_ALTERNATIVO
```
Cualquier otro valor se ignora. `publicar` y `registro-smoke.sh verde` leen la variable; el resumen de `publicar` y el cuerpo del PR de *pass to main* dicen qué smoke aprobó el digest (`omega/smoke-desa` u `omega/smoke-efimero`). El efímero es una verificación más débil que el smoke real: al volver behemoth, desactivar la variable.

### Validar los digests que quedaron sin smoke (#513 a #519)
Cada digest propuesto que siga sin verde se prueba con:
```bash
gh workflow run omega-smoke-efimero.yml --ref desa -f digest=sha256:<64 hex>
```
El digest tiene que haber sido introducido por un commit de desa en `infra/k8s/omega-system/deployment.yaml` (`git log -S<digest>`). Obtenerlos con `git log --format='%h %s' -S'omega-backend@' -- infra/k8s/omega-system/deployment.yaml`. Con la variable activa, el siguiente push a desa los ve como aprobados (`publicar` marca `promoted=true` y no vuelve a lanzar `smoke-desa`).

Hoy ningún control de main exige un smoke verde: `pass-to-main.yml` solo informa en el PR qué smoke aprobó el digest. Si se quiere una compuerta real, bastaría que ese paso falle cuando `registro-smoke.sh verde` devuelve 3 (no se hizo en este cambio).

### Recomendación para `desplegar` y `cadena` (no implementada)
- `cadena` (Trivy offline sobre omega-backend y Swagger UI) usa las bases de `/var/lib/omega/bases/current`. Puede pasar a `ubuntu-24.04` con `ops/omega/bases-temporales.sh`, como ya hacen grype y osv en `omega-engine-contracts.yml`, sin perder el control.
- `desplegar` solo sincroniza Argo CD, valida la admisión y corre el smoke sobre producción. Argo despliega desde Git igual, y el digest llega a main desde desa con *pass to main*. Propuesta: dejarlo como verificación posterior que **no bloquea** si no hay runner (un vigía como `smoke-desa-vigia` que avise sin cancelar), manteniendo el digest aprobado como único control previo. Se pierde la comprobación inmediata de producción, no la de la imagen.
