# Análisis de PII: Presidio y Privado OSS

## Separación de funciones

- **Semgrep-datos**: reglas de código sobre uso o manejo de datos sensibles.
- **Bearer**: análisis estático y de flujo existente; se conserva.
- **Presidio**: localiza posibles valores personales en archivos de texto, sin guardar coincidencias.
- **Privado OSS**: construye un mapa de flujos en Java/Python, desde un proceso host aislado del contenedor de OMEGA.

Detectar presencia de PII **no demuestra exposición**, incumplimiento, ni que los datos sean reales.

## Presidio

Carril `presidio-pii` incluido dentro del grupo `datos` de OMEGA. Guarda `presidio-pii.json`, cuyos resultados solo contienen entidad, archivo, línea y score; nunca el valor original. Su instalación introduce spaCy y el modelo de inglés `en_core_web_sm`; no garantiza detección lingüística en español.

Cobertura inicial argentina:
- CUIT/CUIL: formato y dígito verificador.
- CBU: formato y dígitos verificadores.
- DNI: patrón numérico condicionado al contexto, susceptible a falsos positivos.

No se incluyen CVU (requiere diseñar validación y criterios propios), nombres argentinos ni PDFs/imágenes. Los falsos negativos son posibles; se aplican límites de tamaño para evitar archivos masivos. El análisis no debe ser el único control de detección de PII.

El carril genera hallazgos de tipo **datos** con severidad **informativa** para impedir que una coincidencia numérica se equipare a una vulnerabilidad. La presencia de esos datos en informes y archivos de trabajo requiere cuidado adicional.

## Privado OSS

Por diseño, OMEGA no recibe el socket Docker: un socket de Docker concedería privilegios equivalentes a root del host. Privado CLI, sin embargo, utiliza Docker para ejecutar su motor. Se lo incorpora como un comando explícito en el host, sin conexión con el servicio principal.

1. Instalar Privado CLI siguiendo instrucciones verificadas de `Privado-Inc/privado-cli`. No ejecutar instaladores remotos sin revisarlos.
2. Tener disponible Docker compatible en el host, con acceso autorizado.
3. Ejecutar: `bash scripts/privado_oss.sh dueño/repo`.
4. Revisar `$OMEGA_DATOS/informes/privado-oss/dueño/repo/<timestamp>/privado.json`.

La CLI corre con `--skip-upload`, pero **no** se ha validado que ello suprima toda telemetría; revisar configuración, tráfico de salida y dependencias antes de usar repositorios confidenciales. El primer uso requiere descarga de imágenes. La CLI crea `.privado` dentro de una **copia temporal**, nunca del repositorio original.

**Importante:** estos resultados aún no se normalizan en la matriz de hallazgos ni se importan a DefectDojo. La conversión necesita pruebas de esquema sobre la versión real del motor. No se marca como cobertura equivalente a Bearer.

## Validaciones para habilitar en producción

Construir imagen de la rama y ejecutar `omega verificar`; ejecutar repo de prueba con CUIT/CBU válidos y falsos ejemplos; contrastar cobertura, consumo, errores y confidencialidad. Validar compatibilidad de Privado con Podman en el servidor: no está demostrada. No generar tag de release ni desplegar antes de aprobar el PR.
