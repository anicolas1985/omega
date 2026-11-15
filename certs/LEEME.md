# certs

Si la salida a internet pasa por un proxy que inspecciona TLS, copiá acá la CA corporativa en formato PEM
con extensión `.crt` (por ejemplo `ca-corporativa.crt`) y volvé a correr `./construir.sh`.
Sin archivos `.crt` la imagen usa solo las CA públicas. Git no sube los `.crt` de esta carpeta.
