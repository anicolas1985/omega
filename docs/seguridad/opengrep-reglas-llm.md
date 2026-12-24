# Reglas Opengrep para aplicaciones con LLM

Reglas propias de OMEGA, escritas a mano, en `motores/opengrep/reglas-llm/<lenguaje>.yml`. Cubren el uso de modelos de lenguaje en código C#, Java, JavaScript/TypeScript y Python según el [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/). Estado: **informativas**; el motor todavía no las ejecuta (ver "Secuencia de activación").

Es análisis estático del código de la aplicación. No prueba un modelo en ejecución (ver "Trabajo futuro").

## Qué detecta

Ids `omega-llm-<lenguaje>-<tema>`. Metadata por regla: `category`, `cwe`, `owasp` (`LLM01:2025 ...`), `lenguaje`, `omega_severidad`, `omega_confianza`, `omega_fuente: omega-propias`, `omega_estado: informativa`, `omega_taint`, `technology`, `familia: ia-prompts`. Todas con `severity: INFO`.

| Regla (sufijo) | LLM | CWE | Lenguajes | Qué marca |
|---|---|---|---|---|
| `inventario` | LLM03 Supply Chain | CWE-1357 | py, js, java, cs | Llamada a un SDK o framework de modelos (OpenAI, Anthropic, Bedrock, Gemini, Ollama, LangChain, Semantic Kernel, Spring AI). Es un inventario de uso de IA, no una vulnerabilidad. |
| `inyeccion-prompt` | LLM01 | CWE-77, CWE-1427 | py, js, java, cs | Taint: dato de una petición HTTP llega al prompt o a los mensajes del modelo. |
| `salida-ejecucion` | LLM05 | CWE-78, CWE-94 | py, js, java, cs | Taint: salida del modelo llega a `eval`, `exec` o a un proceso. |
| `salida-sql` | LLM05 | CWE-89 | py, js, java, cs | Taint: salida del modelo concatenada en una consulta SQL. |
| `salida-html` | LLM05 | CWE-79 (py agrega CWE-1336, inyección de plantilla) | py, js | Taint: salida del modelo escrita como HTML sin escapar. |
| `salida-ruta-url` | LLM05 | CWE-22, CWE-918 | py, js | Taint: salida del modelo usada como ruta de archivo o URL. |
| `salida-deserializacion` | LLM05 | CWE-502 | py | Taint: salida del modelo a `pickle`, `yaml.load` y similares. |
| `herramienta-peligrosa` | LLM06 | CWE-250, CWE-78, CWE-89 | py, js, java, cs | Herramienta o función expuesta al modelo que ejecuta comandos o SQL. |
| `secreto-en-system-prompt` | LLM02, LLM07 | CWE-200, CWE-798, CWE-522 | py, js | Credencial escrita en el system prompt. |
| `clave-api-literal` | LLM02 | CWE-798 | py, js | `api_key` con literal en el constructor del SDK. |
| `sin-limite-tokens` | LLM10 | CWE-770 | py, js | Llamada al modelo sin `max_tokens` (o equivalente). |

## Conteo

| Lenguaje | Reglas | Taint | LLM01 | LLM02 | LLM03 | LLM05 | LLM06 | LLM07 | LLM10 |
|---|---|---|---|---|---|---|---|---|---|
| Python | 11 | 6 | 1 | 2 | 1 | 5 | 1 | 1 | 1 |
| JavaScript/TypeScript | 10 | 5 | 1 | 2 | 1 | 4 | 1 | 1 | 1 |
| Java | 5 | 3 | 1 | 0 | 1 | 2 | 1 | 0 | 0 |
| C# | 5 | 3 | 1 | 0 | 1 | 2 | 1 | 0 | 0 |
| **Total** | **31** | **17** | | | | | | | |

Una regla puede llevar dos categorías (`secreto-en-system-prompt` es LLM02 y LLM07), por lo que las columnas suman más que el número de reglas.

## Qué NO detecta

- LLM02, LLM07 y LLM10 no tienen cobertura en Java ni en C#.
- Datos personales en el system prompt: solo se detectan credenciales.
- LLM10 (consumo sin límite) no se evalúa en el SDK de Anthropic.
- Deserialización de la salida del modelo (LLM05) solo en Python; no en JavaScript, Java ni C#.
- En Semantic Kernel (C#), un atributo `[KernelFunction, ...]` con más argumentos no se reconoce como herramienta.
- LLM04 (envenenamiento de datos), LLM08 (vectores y embeddings) y LLM09 (desinformación) no son detectables con reglas estáticas sobre código.
- Flujos entre archivos más allá de lo que alcanza `--enable-interfile`; datos que pasan por una base de datos o una cola.
- Secretos por formato de clave (`sk-`, `sk-ant-`): ya los cubre gitleaks (motores adicionales). Decisión: no duplicar. La regla `clave-api-literal` marca el uso estructural en el SDK, sin patrones de formato, y excluye valores de relleno (`fake-key`, `dummy`, `ollama`, `lm-studio`, `your-...`).
- El inventario está etiquetado LLM03:2025 Supply Chain porque el uso de un modelo o SDK de terceros es una dependencia de la cadena de suministro. No es un hallazgo de vulnerabilidad.

## Falsos positivos esperados

- `inventario` marca cada llamada: en proyectos de ejemplo es la regla dominante (ver mediciones). Es informativa por diseño.
- `sin-limite-tokens` marca llamadas donde el límite se fija por configuración global o en otra capa (por ejemplo `responses.create` en scripts de evaluación).
- `inyeccion-prompt` marca el flujo aunque el dato esté validado por una función propia que la regla no conoce. Que un dato del usuario llegue al prompt es esperado en un chat; la regla pide revisar la validación y el aislamiento del rol de usuario.
- `herramienta-peligrosa` marca la función por su contenido, no por haberse registrado realmente como herramienta del modelo en todos los frameworks.
- `herramienta-peligrosa` excluye las llamadas con argumentos literales (por ejemplo `exec("date")`, `executeUpdate("...")`, `new ProcessBuilder("ls", "-l")`, `new SqlCommand("...")`) en todos los lenguajes, igual que la versión de Python.

## Pendiente para el PR de activación

- La metadata `omega_confianza` y `omega_estado` es declarativa: `omega/analisis.py` solo baja la confianza con la etiqueta SARIF `LOW CONFIDENCE`, que viene de `metadata.confidence: LOW`. Hoy `herramienta-peligrosa` y `sin-limite-tokens` (LOW) no llegan al informe como `confianza: baja` ni P3. Las reglas OWASP vendorizadas se comportan igual. Conviene resolverlo al activar las reglas (leer `omega_confianza` o agregar `confidence` a la metadata), no en este cambio.

## Cómo se ve en el informe

Los hallazgos de reglas `omega-llm-*` llevan `familia: "IA / Prompts"` (`omega/analisis.py`, constante `FAMILIA_LLM`). No hay una capacidad nueva: siguen en la capacidad SAST (o Flujo de datos), así que planes, cobertura y `unir_sast` no cambian. Si Semgrep y Opengrep coinciden en ruta, línea y CWE, la fila unida conserva la familia. La severidad es informativa (`note`) hasta calibrar. Esta versión expone el campo en los datos del análisis; no agrega un grupo propio en la interfaz.

Tests: `tests/test_opengrep_reglas_llm.py` (clase `FamiliaEnElInforme`).

## Mediciones

`opengrep scan --config motores/opengrep/reglas-llm --enable-interfile --jobs 2 --json` (2 jobs, tarballs de `codeload.github.com` en la rama principal), todas con exit 0 y sin errores:

| Objetivo | Lenguaje | Archivos de código | Tiempo | Hallazgos | Por regla |
|---|---|---|---|---|---|
| langchain-ai/chat-langchain | Python | 131 | 1 s | 0 | (ninguna) |
| openai/openai-cookbook (solo `*.py`) | Python | 547 | 3 s | 19 | inventario 13, sin-limite-tokens 6 |
| microsoft/semantic-kernel (`dotnet/samples`, `python/samples`) | C# y Python | 983 (595 C#, 370 Python) | 2 s | 280 tras el ajuste | csharp-inventario 279, csharp-inyeccion-prompt 1 |
| spring-projects/spring-ai-examples | Java | 166 (160 Java) | 1 s | 51 | java-inventario 49, java-inyeccion-prompt 2 |

Revisión a mano de una muestra:

- `chat-langchain` usa LangChain mediante agentes y wrappers que las reglas no reconocen: 0 hallazgos. Es un límite de cobertura, no un resultado limpio.
- `openai-cookbook`: los 6 `sin-limite-tokens` son llamadas reales sin límite (verdaderos positivos de baja gravedad).
- `semantic-kernel`: el `inyeccion-prompt` de C# (`AgentCompletionsController`, `AddUserMessage(request.Prompt)`) es un verdadero positivo. Las 3 detecciones iniciales de `python-clave-api-literal` eran falsos positivos (`api_key="fake-key"` para LM Studio y Ollama); se ajustó la regla para excluir valores de relleno y se agregó el fixture negativo en `tests/fixtures_llm/python/negativo_langchain.py`.
- `spring-ai-examples`: los 2 `inyeccion-prompt` (`ChatController`) son verdaderos positivos: el parámetro HTTP llega a `prompt(...)`.

## Secuencia de activación

El digest de `omega/extended_lock.json` apunta a una imagen sin estas reglas. Si el comando del contrato apuntara hoy a `/reglas/llm`, el Job fallaría. Por eso este trabajo **no** modifica `CONTRACTS["opengrep"]` en `omega/engines.py`.

1. Merge a `desa`. El Dockerfile copia las reglas a `/reglas/llm/` y el workflow `omega-opengrep-imagen.yml` las valida sin red.
2. El CI publica y firma la imagen nueva (`omega-v2-opengrep`).
3. PR atómico que fija el digest nuevo en `omega/extended_lock.json` y agrega `--config /reglas/owasp --config /reglas/llm` al comando de `omega/engines.py` y a `tests/test_opengrep_paralelo.py`. Ambas entran juntas porque el PR de activación de las reglas OWASP todavía no se hizo: `omega/engines.py` hoy no tiene `/reglas/owasp`.
4. Calibración: subir la severidad regla por regla (`omega_estado`) según los falsos positivos medidos.

## Trabajo futuro

Pruebas dinámicas con Promptfoo (inyección de prompt, fuga de datos, jailbreaks contra el modelo en ejecución). Necesitan un endpoint objetivo accesible y un modelo generador de casos de ataque, que hoy OMEGA no provee.
