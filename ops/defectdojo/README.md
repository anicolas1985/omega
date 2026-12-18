# DefectDojo en Argo CD

Dos apps independientes, ambas con primera sincronización manual y sin finalizer (borrar la Application no borra recursos ni datos):

| App | Qué despliega | Namespace |
|---|---|---|
| `defectdojo-db` | PostgreSQL 17 (StatefulSet, volumen propio de 10 Gi que se retiene al borrar) | `defectdojo-db` |
| `defectdojo` | Chart oficial `defectdojo` 1.9.73 (aplicación 3.5.300) + políticas de red del namespace | `defectdojo` |

El chart corre con su base apagada y apunta a `postgres.defectdojo-db.svc.cluster.local`. Valkey (broker de Celery) es el del chart y es efímero.

## Antes de sincronizar en el entorno de despliegue

Si ya hay adjuntos, detené las escrituras y copiá /app/media del Pod Django actual a un respaldo protegido **antes** de reemplazarlo. Verificá los archivos y sus huellas. El nuevo PVC defectdojo-django-media (5 Gi, local-path, ReadWriteOnce) empieza vacío. Restaurá los adjuntos con sus permisos y comprobá las huellas y una descarga antes de reabrir el servicio. Conservá una copia fuera del nodo.

Pedí a la CA interna un certificado de servidor con SAN DNS defectdojo-django.defectdojo.svc.cluster.local, DNS localhost e IP 127.0.0.1. Guardá la cadena tls.crt, su clave tls.key (modo 0600) y la CA pública ca.crt en ~/.local/share/defectdojo-auth/ fuera del repositorio. No copies la clave de la CA. El namespace omega-system debe existir. El bootstrap valida el certificado, instala el Secret de nginx y publica solo la CA en omega-system. Para rotar renová los archivos, repetí el bootstrap y reiniciá nginx de forma controlada. Verificá que el Core haya recibido la nueva CA.

## Puesta en marcha (en el entorno de despliegue)

```
ops/defectdojo/bootstrap.sh --sincronizar
```

Crea los namespaces y los Secrets (fuera de Git, con contraseñas aleatorias en `~/.local/share/defectdojo-auth/`), da de alta las apps y sincroniza primero la base y después DefectDojo.

Ingreso: `https://127.0.0.1:8443/` desdel entorno de despliegue. El túnel lo deja corriendo el servicio de systemd `defectdojo-port-forward` (lo crea `ops/defectdojo/activar-acceso-local.sh`, que también corre al final de `bootstrap.sh --sincronizar`). Usuario `admin`; contraseña en `~/.local/share/defectdojo-auth/admin-password`. Importá la CA interna en el cliente.

## Conexión con OMEGA

1. En DefectDojo, generar un token de API del usuario `admin` (o de un usuario de servicio) y guardarlo en el Secret `omega-defectdojo` de `omega-system` (clave `token`).
2. En OMEGA, Ajustes → DefectDojo: URL `https://defectdojo-django.defectdojo.svc.cluster.local`, modo supervisado y verificación TLS obligatoria.
3. La política `omega-v2-core-defectdojo` ya permite al Core llegar solo al Pod de Django, puerto 8443.

## Seguridad

- Ningún Secret vive en Git; el chart no genera ninguno.
- Sin Ingress: acceso solo dentro del clúster y por port-forward.
- Políticas default-deny en ambos namespaces; la base solo acepta a los Pods de DefectDojo.
- Los Pods de DefectDojo no tienen salida a Internet (no se consultan fuentes externas de enriquecimiento).
- El paquete del chart se verifica en CI contra `chart.sha256`.
- `defectdojo` se exige en Pod Security `baseline` y se audita contra `restricted`; se sube a `restricted` cuando no queden avisos.

## Pendiente (a propósito)

- Fijar por digest Django y nginx.
- Configuración de deduplicación de DefectDojo: falta verificar el formato exacto de las variables.
- Copia de seguridad de la base (`pg_dump` programado) y de los adjuntos del PVC.
- Activar la sincronización automática cuando todo esté sano.

## Cómo se agregan apps nuevas

Argo CD vigila `ops/argocd/apps` en `main` (aplicación `omega-root`, creada por `bootstrap.sh`). Para dar de alta algo nuevo, se agrega un YAML de `Application` o `AppProject` en esa carpeta y se mergea el PR: Argo lo crea solo.

- Una app con `syncPolicy.automated` se sincroniza apenas aparece. Para algo que necesita Secrets, empezá sin `automated` y sincronizá a mano cuando existan los Secrets.
- Quitar un archivo de la carpeta no borra la app ni sus recursos (prune está apagado en la raíz).
