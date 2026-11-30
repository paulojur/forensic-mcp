# ADR-005: Selección del modelo local para la capa agéntica

- **Estado:** Aceptada
- **Fecha:** 2026-11-13

## Contexto

El requisito no funcional RNF1 exige operación completamente offline durante el
análisis, lo que descarta el uso de modelos servidos desde la nube y fija la
necesidad de un modelo ejecutado localmente. El entorno de referencia es
Windows 11 con WSL2 (Ubuntu 24.04), equipado con una GPU NVIDIA GTX 1650 de
4 GB de VRAM, 7,8 GB de memoria asignada al subsistema Linux y 12
procesadores. La capa agéntica debe emitir llamadas de herramienta conformes
al esquema MCP de las cinco herramientas del servidor.

## Problema

La elección de modelo no es neutral para los objetivos del trabajo. Un modelo
que emita llamadas malformadas o que introduzca latencias incompatibles con el
protocolo experimental invalida la medición de la condición C, con
independencia de la calidad del servidor MCP. Además, no todos los modelos
publicados en el runtime local soportan invocación de herramientas, y los
modelos de razonamiento introducen un coste por vuelta que no aporta valor en
una tarea de selección de herramienta.

## Evaluación realizada

Se ejecutó una batería de cinco preguntas representativas sobre el conjunto de
las cinco herramientas del servidor, con tres repeticiones por modelo,
temperatura 0, semilla fija y contexto de 2048 tokens. Las preguntas cubren
complejidad creciente: parámetro opcional, raíz implícita, parámetro entero
obligatorio, extracción de ruta y extracción de dos marcas temporales en ISO
8601.

| Modelo | Soporte de herramientas | Herramienta correcta | Argumentos válidos | Latencia media (s) |
|---|---|---|---|---|
| llama3.2:3b | Sí | 15/15 | 15/15 | 0,7 |
| qwen2.5:3b | Sí | 15/15 | 12/15 | 0,7 |
| qwen3:4b | Sí | 0/1 | 0/1 | 103,0 |
| gemma3:4b | No | — | — | — |

El procedimiento completo, con las cinco preguntas, los esquemas de herramienta empleados y el cálculo de agregados, se conserva en scripts/mini-benchmark.py. Las mediciones se reproducen con python3 scripts/mini-benchmark.py --models llama3.2:3b qwen2.5:3b --runs 3.

## Decisión

Se adopta **llama3.2:3b** como modelo de la capa agéntica para las condiciones
B y C del protocolo experimental.

El criterio determinante no es la latencia, idéntica en los dos modelos
viables, sino la validez semántica de los argumentos: qwen2.5:3b propuso
inodo 1 como directorio raíz en las tres repeticiones, un valor
sintácticamente válido pero incorrecto en un volumen NTFS, donde la raíz
corresponde al inodo 5. El fallo no produce error de ejecución, sino una
respuesta real sobre el artefacto equivocado.

## Alternativas rechazadas

- **qwen3:4b:** emitió llamadas correctas cuando las emitió, pero el
  razonamiento interno consumió entre 944 y 2032 tokens por llamada, con
  latencias de 54 a 121 s por vuelta. El parámetro think:false no es
  respetado por el runtime en esta familia. Inviable para el protocolo.

- **qwen2.5:3b:** latencia equivalente a la solución adoptada, pero con
  fabricación de argumentos plausibles en el caso de la raíz implícita.

- **gemma3:4b:** el runtime devuelve error explícito de ausencia de soporte
  de herramientas para esta etiqueta del modelo.

- **Modelos en la nube:** descartados por incompatibilidad directa con el
  RNF1 y con el contrato de seguridad de las evidencias (sección 2.3), que
  fundamenta la ausencia de red como control de exfiltración.

## Consecuencias

- **Positivas:** el protocolo experimental resulta viable en el hardware de
  referencia. Con una latencia media de 0,7 s por llamada, el tiempo de modelo
  de las 93 llamadas estimadas por condición se sitúa en torno a 65 segundos,
  por lo que el coste del protocolo pasa a estar dominado por la ejecución de
  las herramientas TSK y no por la inferencia.

- **Positivas:** la dispersión observada en el modelo adoptado (0,29 s a
  1,38 s) es estrecha, lo que respalda el comportamiento determinista exigido
  por el RNF2 con temperatura 0 y semilla fija.

- **Negativas / Requisitos operativos:** el modelo debe mantenerse cargado en
  VRAM entre llamadas (keep_alive) para no penalizar cada vuelta con el tiempo
  de carga. El contexto se limita a 2048 tokens, lo que restringe el número de
  turnos antes de que el historial de herramientas desplace información útil.

## Limitaciones del estudio de selección

- Se evaluó únicamente la primera llamada de cada pregunta, no el ciclo
  multi-turno completo con realimentación de resultados de herramientas.
- No se ejecutó ninguna herramienta durante la medición: se midió la emisión
  de la llamada, no la finalización de la tarea por el agente.
- El tamaño de muestra es n=3 por celda; se reporta media y amplitud, no
  desviación estándar.
- Las preguntas se formularon únicamente en castellano. No se evaluó la
  degradación con otros idiomas ni con rutas de longitud elevada.

## Consecuencia derivada para el diseño del servidor

La fabricación de argumentos plausibles observada en qwen2.5:3b justifica la
validación semántica de parámetros en el servidor MCP: un inodo inexistente o
fuera del rango de la partición debe producir un error estructurado, y no una
consulta ejecutada sobre el artefacto equivocado.

## Nota de corrección (2026-11-30) — Re-evaluación con firmas reales del servidor

La evaluación original de 2026-11-13 utilizó esquemas simplificados escritos a
mano en `scripts/mini-benchmark.py` que no coincidían exactamente con las
firmas reales de `src/forensic_mcp/server.py` (cuatro herramientas registradas,
`dir_inode: str`, `inode: str`, `start_time_utc`/`end_time_utc`, `expected_hash`
sin descripción de parámetro y ausencia de RF4/RF5).

El 2026-11-30 se reescribió `scripts/mini-benchmark.py` para descubrir las
cuatro herramientas en tiempo de ejecución vía MCP `stdio` (`list_tools()`),
aplicar exactamente la misma proyección compacta que el agente
(`project_tools_for_ollama(bind_session_constants=True)`, vinculando en el
harness `image_path`, `file_path`, `case_id`, `source_id`, `source_hash` y
`partition_offset`) e incluir el prompt de sistema versionado
(`agent/prompts/system_es.md`), con `temperature=0`, `seed=42`, `num_ctx=2048`
y `n=3` repeticiones sobre las cinco preguntas originales:

| Modelo | Herramienta correcta | Argumentos válidos | Latencia media (s) | Mín (s) | Máx (s) | Muestras |
|---|---|---|---|---|---|---|
| llama3.2:3b | 15/15 | 10/15 | 1,00 | 0,28 | 3,27 | 15 |
| qwen2.5:3b | 9/15 | 6/15 | 1,80 | 0,41 | 6,65 | 15 |

### Hallazgos de la re-evaluación

- **La decisión se mantiene:** `llama3.2:3b` conserva una ventaja clara sobre
  `qwen2.5:3b` tanto en selección de herramienta (`15/15` frente a `9/15`) como
  en validez de argumentos (`10/15` frente a `6/15`) y latencia media (`1,00 s`
  frente a `1,80 s`).
- **Degradación medible con esquemas reales sin descripciones por parámetro:**
  - En `Q1_hash`, `llama3.2:3b` eligió `hash_evidence_file` 3/3 veces pero
    fabricó un `expected_hash` sintético (`MD5:1234...`) en las tres corridas al
    carecer el parámetro de descripción en el esquema Pydantic; el servidor
    rechaza ese valor con error estructurado `INVALID_INPUT`, confirmando que la
    frontera real de seguridad reside en la validación del servidor y no en el
    prompt.
  - En `Q4_tl_prefix`, `llama3.2:3b` acertó 1/3 veces y emitió `path_prefix: ""`
    en 2/3 corridas pese a `temperature=0` y `seed=42`, evidenciando varianza
    residual en inferencia GPU de un modelo 3B.
  - En `Q2_root`, `llama3.2:3b` acertó 3/3 veces (raíz implícita), mientras que
    `qwen2.5:3b` fabricó `dir_inode: "root"` en 3/3 corridas y omitió la llamada
    de herramienta en `Q1_hash` (0/3) y `Q4_tl_prefix` (0/3).
- **Consumo de contexto medido:** cada consulta inicial con prompt de sistema y
  las cuatro herramientas proyectadas consumió entre `1001` y `1023` tokens
  (`~50 %` de `num_ctx=2048`), dejando margen operativo de ~1000 tokens para el
  resultado truncado de la herramienta y la salida del modelo.