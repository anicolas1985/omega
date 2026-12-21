# Pruebas curl: guía de operación

Para el admin. El diseño completo está en [curls-adhoc-diseno.md](curls-adhoc-diseno.md) y la política de red en [curls-evaluacion-red.md](curls-evaluacion-red.md).

## Cargar una prueba

1. Declarar los hosts permitidos globales en Ajustes → Pruebas curl (permiso `ajustes`). Es la lista maestra: una prueba solo puede apuntar a un subconjunto.
2. En Ajustes → Pruebas curl, elegir el nodo del catálogo (institución, producto, componente o repositorio) y pegar el curl tal cual. El analizador acepta lo habitual (comillas mezcladas, `\` de continuación, `curl.exe`) y muestra las advertencias de lo que ignora.
3. Elegir los hosts de la prueba, la severidad (por defecto `media`) y el criterio de aceptación.
4. Usar «Ejecutar en seco» para ver el resultado y la captura antes de dejarla vigente.

Una prueba cargada en un nodo superior aplica a todos los repositorios que cuelgan de él. Cada cambio crea una revisión nueva; borrar es una baja lógica.

## Criterio de aceptación

El criterio es un conjunto de aserciones combinables (estado, cabeceras, cuerpo, JSON, tiempos, etc.; catálogo en la sección 5.1 del diseño). Una prueba de varios pasos puede extraer valores de un paso para usarlos en el siguiente. Cada paso termina con uno de tres veredictos:

| Veredicto | Significado | Hallazgo |
|---|---|---|
| `cumple` | Se cumplió el criterio. | Ninguno. Queda como evidencia de control aprobado. |
| `no_cumple` | Una aserción falló. | Regla `curl-prueba`, con la severidad de la prueba y la primera aserción fallida. |
| `error` | No se pudo ejecutar (red, host no permitido, secreto faltante, límite). | Hallazgo informativo. |

## Hosts globales y confirmación

Agregar un host abre la red de todas las pruebas, así que `POST /api/curls/ajustes` exige `confirmar_hosts_nuevos` con exactamente los hosts agregados. La pantalla los muestra y pide confirmar. Quedan dos registros de auditoría: `curls.hosts` (lista completa) y `curls.hosts.agregados` (solo los nuevos). Quitar hosts no pide confirmación.

Los hosts internos solo se admiten si además están en `OMEGA_DESTINOS_INTERNOS`.

## Secretos

Los secretos no van en el curl: se escribe `${SECRETO:alias}` y el Core resuelve el alias desde la bóveda al ejecutar. Para que un alias sirva a una prueba curl debe tener:

- `kind`: `header_token`, `api_key`, `basic_auth` o `generic`.
- `source_match`: `curl` o `*`.

Si el alias no existe o no cumple, se trata como faltante y el paso queda en `error`. Todo valor extraído de una respuesta se trata como secreto, salvo que la extracción diga `"secreto": false`. La evidencia sale con tapado total (sin prefijo).

## Red

El Worker pide la ejecución al Core y el Core es el único que sale a los hosts declarados. Worker hacia Core (8080) ya viene en los manifiestos (`worker-core-red.yaml`) y en la red `worker-core` de Compose; plataforma tiene que habilitar, por cada host global, DNS y TCP desde el Core. Detalle y ejemplos en [curls-evaluacion-red.md](curls-evaluacion-red.md). Sin pruebas cargadas no hay tráfico nuevo.

## Cuándo corren

Las pruebas no son un motor de `engines.CHECKS` ni se activan por separado: corren en toda evaluación de un repositorio que tenga pruebas vigentes. No existe un interruptor por prueba ni por evaluación (decisión D8, pendiente de confirmar). Límites: 2 en paralelo, 120 s por prueba, 600 s por evaluación.

## Qué ve el usuario

- **En la evaluación:** los resultados por prueba y paso, con la captura SVG, y la cobertura «Pruebas HTTP ad-hoc». Una prueba que no cumple genera un hallazgo con la severidad de la prueba y no cambia el estado de la evaluación. Solo una prueba que no pudo ejecutarse (error de red, tiempo agotado, secreto faltante) deja la evaluación parcial y la cobertura «Pruebas HTTP ad-hoc» sin evidencia.
- **En el informe HTML:** la captura SVG en línea, ya tapada y verificada.
- **En el PDF:** la misma evidencia como texto (el PDF no dibuja imágenes) y un aviso que remite al informe HTML.
- **En la API:** `GET /api/evaluations/{evaluacion}/curls` (resultados tapados, sin la imagen) y `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg`.
