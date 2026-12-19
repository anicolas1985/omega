# Pruebas de despliegue

Al publicar un digest nuevo en desa, CI espera la sincronización de Core y Worker. El smoke rápido comprueba el rollout y la salud, abre una sesión temporal y distribuye cinco pruebas entre tres procesos en el mismo runner. Interfaz, sesión y API tienen 20 segundos cada una. La denegación de red tiene 150 segundos y la evaluación demo de Gitleaks con evidencia de los pods tiene 120 segundos. El paso completo tiene un límite de cinco minutos. Son límites, no mediciones del clúster.

En Actions, elegí **omega · full test manual**, rama **desa**, y especificá la prueba. Usa el entorno de desarrollo desplegado, sin publicar imágenes ni actualizar bases. El valor por defecto es `full`. Las cuentas de smoke y el puerto local son compartidos dentro del entorno. Los dos workflows serializan el uso del entorno.

- `rapido` ejecuta las cinco pruebas anteriores. Para repetir una sola usá `interfaz`, `sesion`, `api`, `red` o `gitleaks`.
- `full` comprueba interfaz, sesión, API y red, ejecuta cada motor por separado, verifica la agenda, los dos comandos personalizados y el estado de inteligencia. Al final ejecuta `integracion` sin competir con las anteriores. La prueba conjunta exige todos los motores y valida normalización e informes. La indisponibilidad de KEV se registra como advertencia.
- Para repetir solo un motor usá su nombre en `ops/omega/smoke-plan.py`. Se incluyen sus dependencias de ejecución. Cada evaluación individual tiene cinco minutos. También se puede elegir `agenda`, `sast` (biblioteca), `scorecard-test`, `inteligencia` o `integracion`.

Cada prueba publica su grupo de logs y su resultado en el resumen. Un error individual deja continuar al resto y falla el resultado consolidado. Si una tarea falla de forma terminal o se agota el plazo se solicita cancelar la evaluación de prueba. Los límites del Worker para usuarios habituales se conservan. Usá el Full Test antes de liberar una versión o después de modificar motores, bases, permisos u orquestación. La ejecución es manual.
