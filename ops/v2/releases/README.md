# Primera entrega OCI de OMEGA v2

Imágenes por digest extraídas del artifact `imagenes-v2-d938e761356195238a836b1dd3e31a5d747ebb40` del [workflow exitoso](https://github.com/anicolas1985/omega/actions/runs/45043018834), versión de código `d938e761356195238a836b1dd3e31a5d747ebb40`.

- `primeros-motores.json`: cdxgen, Semgrep y Trivy.
- `primer-worker.txt`: worker que contiene el runner DAG/Jobs.

Son **candidatas de PoC**, no versiones productivas. La publicación y pruebas de arranque de las imágenes fueron exitosas en GitHub Actions; aún no se ejecutó un análisis real en el clúster de Ganimede.

Estas referencias fijan imágenes por digest en el runtime. Los Dockerfiles todavía referencian imágenes base por etiqueta, pendiente de endurecer la reproducibilidad del build.

Las imágenes no sustituyen el Deployment `omega` v1.5.6. No habilitar una aplicación Argo CD adicional sin revisar política de sincronización, permisos y almacenamiento.
