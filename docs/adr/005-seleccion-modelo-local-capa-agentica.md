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

*Estado de implementación (2026-12-01):* la validación de formato de inodos
(`inode` en `get_file_metadata` y `dir_inode` en `list_directory`) está
implementada en `src/forensic_mcp/adapters/tsk.py` (`validate_inode_format`) y
`src/forensic_mcp/tools/metadata.py` antes de invocar cualquier binario TSK:
solo se aceptan enteros decimales o tripletes NTFS (`^\d+-\d+-\d+$`),
devolviendo `INVALID_INPUT` sin lanzar subproceso ante nombres de fichero o
rutas. Asimismo, `format_tsk_execution_error` limita `TSK_EXECUTION_ERROR` al
código de salida, la primera línea de error y el comando intentado, eliminando
los volcados `usage:` (~1,5 KB) que contaminaban el contexto del modelo.

## Reconciliación con firmas reales del servidor (2026-11-30)

Esta sección reconcilia el registro histórico de 2026-11-13 (que se conserva
intacto arriba como acta de la decisión inicial) con la primera medición
realizada sobre las firmas reales registradas en `src/forensic_mcp/server.py`.

### Procedimiento, resultados vigentes y ubicación de datos brutos

El 2026-11-30 se reescribió `scripts/mini-benchmark.py` para descubrir las
cuatro herramientas reales en tiempo de ejecución vía MCP `stdio`
(`list_tools()`), proyectarlas con exactamente la misma función que el agente
(`project_tools_for_ollama(bind_session_constants=True)`, inyectando en el
harness `image_path`, `file_path`, `case_id`, `source_id`, `source_hash` y
`partition_offset`) e incluir el prompt de sistema versionado
(`agent/prompts/system_es.md`), con `temperature=0`, `seed=42`, `num_ctx=2048`
y `n=3` repeticiones sobre las cinco preguntas originales:

| Modelo | Herramienta correcta | Argumentos válidos | Latencia media (s) | Mín (s) | Máx (s) | Muestras |
|---|---|---|---|---|---|---|
| llama3.2:3b | 15/15 | 10/15 | 1,00 | 0,28 | 3,27 | 15 |
| qwen2.5:3b | 9/15 | 6/15 | 1,80 | 0,41 | 6,65 | 15 |

Consumo de contexto medido en cada consulta inicial: `1001–1023` tokens
(`~50 %` de `num_ctx=2048`).

Los resultados brutos se generan localmente en `bench_raw.json` y
`bench_raw.csv` en la raíz del repositorio y **no están versionados** (excluidos
en `.gitignore`). La tabla y los ficheros brutos se regeneran con:

```bash
source .venv/bin/activate && PYTHONPATH=src:. python3 scripts/mini-benchmark.py --models llama3.2:3b qwen2.5:3b --runs 3
```

### Encuadre metodológico (no comparabilidad con la tabla original)

- **No existe regresión de `15/15` a `10/15`:** la evaluación original de
  2026-11-13 medía una tarea distinta con esquemas simplificados escritos a mano
  que no coincidían con las firmas del servidor. Esta es la **primera medición
  válida** sobre el servidor real, no una repetición con peor resultado.
- **Tres cambios simultáneos en la dificultad:** las firmas reales (sin
  descripciones por parámetro en Pydantic) hacen la tarea más difícil; la
  inyección de constantes de sesión en el harness la hace más fácil; y la
  inclusión de `agent/prompts/system_es.md` altera el comportamiento medido.
  Al haber cambiado los tres factores a la vez, **los números nuevos no son
  comparables con los originales en ninguna dirección**.
- **Nivel absoluto vigente para la memoria:** el nivel absoluto es inferior al
  estimado inicialmente; **la memoria debe citar `10/15` argumentos válidos para
  `llama3.2:3b`, nunca `15/15`**.

### Decisión vigente y conclusiones originales retiradas

- **La decisión de adoptar `llama3.2:3b` se mantiene:** supera a `qwen2.5:3b` en
  herramienta correcta (`15/15` frente a `9/15`, margen amplio), en argumentos
  válidos (`10/15` frente a `6/15`, margen menor pero favorable) y en latencia
  media (`1,00 s` frente a `1,80 s`).
- **Retirada explícita de la afirmación sobre dispersión y RNF2:** se retira la
  frase original «*la dispersión observada en el modelo adoptado (0,29 s a
  1,38 s) es estrecha, lo que respalda el comportamiento determinista exigido
  por el RNF2*». El máximo medido pasó a **`3,27 s`** y se observó varianza
  semántica en argumentos; **esta frase no puede citarse en la memoria**.
- **Latencia revisada:** queda superada la estimación original «*Con una
  latencia media de 0,7 s por llamada, el tiempo de modelo de las 93 llamadas
  estimadas por condición se sitúa en torno a 65 segundos*» (con `1,00 s` de
  media, 93 llamadas se sitúan en torno a `93 s`).

### Definición de argumento válido y descomposición de los 5 fallos (`llama3.2:3b`)

En `scripts/mini-benchmark.py`, una llamada cuenta como **argumento válido**
solo si selecciona la herramienta correcta, emite un objeto JSON parseable y
satisface el validador semántico de su pregunta:
- `Q1_hash` (`hash_evidence_file`): `expected_hash` ausente o vacío (sin hash
  inventado).
- `Q2_root` (`list_directory`): `dir_inode` ausente o vacío (raíz implícita).
- `Q3_meta` (`get_file_metadata`): `inode` de tipo `str` igual a `"35"`.
- `Q4_tl_prefix` (`build_timeline`): `path_prefix` de tipo `str` que contenga
  `/Documents and Settings/Mr. Evil`.
- `Q5_tl_range` (`build_timeline`): `start_time_utc` y `end_time_utc` ambos
  `str` no vacíos.

**Descomposición exacta de los 5 argumentos inválidos de `llama3.2:3b` (`10/15`):**
- **3/3 en `Q1_hash`:** `expected_hash` sintético fabricado
  (`'MD5:1234567890abcdef,SHA-256:...'`).
- **2/3 en `Q4_tl_prefix`:** `path_prefix` vacío (`""`) en las repeticiones 2
  y 3 (acierto en la repetición 1).
- Las tres preguntas restantes obtuvieron `3/3` válidos (`Q2_root`, `Q3_meta` y
  `Q5_tl_range`). En contraste, `qwen2.5:3b` omitió la llamada en `Q1_hash`
  (`0/3`) y `Q4_tl_prefix` (`0/3`), y fabricó `dir_inode: "root"` en `Q2_root`
  (`0/3`).

### Encuadre del RNF2 y validación empírica en el modelo adoptado

- **Encuadre del RNF2:** el determinismo es propiedad del servidor MCP y de sus
  herramientas, demostrada en la suite por
  `test_real_image_build_timeline_determinism`. La generación de argumentos por
  el modelo **no es determinista** (`path_prefix: ""` en 2 de 3 ejecuciones con
  `temperature=0` y `seed=42`). La reproducibilidad del análisis queda
  garantizada por la traza de sesión (`agent/sessions/*.json` enlazada vía
  `rpc_call_id` con `audit.jsonl`), que fija los argumentos efectivamente
  usados, y por la puerta humana (`s/n`) registrada en `decisions.jsonl`.
- **Validación empírica de la fabricación:** `llama3.2:3b` propuso un
  `expected_hash` sintético en `3/3` ejecuciones de `Q1_hash` y el servidor lo
  rechazó con error estructurado `INVALID_INPUT`. Esto valida empíricamente
  sobre el **modelo adoptado** la «Consecuencia derivada para el diseño del
  servidor» que la ADR original atribuía solo al modelo rechazado
  (`qwen2.5:3b`).
