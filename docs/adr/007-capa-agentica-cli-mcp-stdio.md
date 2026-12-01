# ADR-007: Capa agéntica CLI sobre MCP stdio, presupuesto de contexto y registro unificado de dictámenes

- **Estado:** Aceptada
- **Fecha:** 2026-11-30

## Contexto

El Hito v0.5.0 incorpora la capa agéntica CLI (`scripts/agent.py`, `src/forensic_mcp/agent.py`) que conecta el modelo local seleccionado en la [ADR-005](005-seleccion-modelo-local-capa-agentica.md) (`llama3.2:3b`, `num_ctx=2048`) con el servidor MCP forense (`src/forensic_mcp/server.py`). Esta integración debe satisfacer simultáneamente:
1. El aislamiento de procesos y transporte estándar exigido en la sección 2.1 (`stdio`).
2. El aislamiento de red (RNF1) sin añadir dependencias web ni SDKs de terceros a `pyproject.toml`.
3. La viabilidad operativa dentro del límite de 2048 tokens de contexto fijado por la ADR-005.
4. La validez experimental del protocolo comparativo entre las condiciones A, B y C del capítulo 4.
5. La unificación del registro de dictámenes humanos (`decisions.jsonl`) señalada como deuda en la [ADR-006](006-backend-local-e-interfaz-offline.md).

## Decisiones

### 1. Transporte MCP estándar por `stdio` (`src/forensic_mcp/mcp_client.py`)
El agente nunca importa ni invoca el servidor en proceso ni abre la imagen forense directamente. `ForensicMCPStdioClient` lanza `python -m forensic_mcp.server` como subproceso aislado utilizando el cliente oficial `mcp.client.stdio.stdio_client` + `ClientSession` (SDK `mcp==2.3.0`).

Al inicio de cada sesión en Condición C, el agente descubre dinámicamente las herramientas registradas mediante `session.list_tools()` —hoy cuatro: `hash_evidence_file`, `get_file_metadata`, `list_directory` y `build_timeline`— sin hardcodear ninguna lista en el código ni en el prompt.

### 2. Cliente HTTP mínimo con `urllib` sin SDK
La comunicación con Ollama (`/api/chat`) se implementa en `OllamaClient` con `urllib.request` de la biblioteca estándar, evitando añadir dependencias a `pyproject.toml`. Para preservar el RNF1, `validate_loopback_ollama_url` rechaza explícitamente cualquier URL cuyo esquema no sea `http` o cuyo host no sea `127.0.0.1` ni `localhost`. Los hiperparámetros quedan fijados según ADR-005 (`model="llama3.2:3b"`, `temperature=0.0`, `seed=42`, `num_ctx=2048`, `keep_alive="15m"`, `stream=False`).

### 3. Política de presupuesto de contexto en `num_ctx = 2048`
No se amplía `num_ctx` para mantener intacta la línea base de la ADR-005. Las mediciones reales sobre `llama3.2:3b` mostraron que los esquemas MCP crudos consumen `691` tokens y un solo `build_timeline` de 20 eventos supera `2.900` tokens (desbordando la ventana en el turno 1). Para operar dentro de `2048` tokens sin truncamiento silencioso:
- **Proyección compacta de esquemas:** derivada en runtime desde `list_tools()` (`project_tools_for_ollama`), eliminando ruido de JSON Schema (`title`, `anyOf` con `null`) y reduciendo el bloque de herramientas a `436` tokens.
- **Truncamiento acotado con metadatos explícitos:** `N = 5` eventos en `build_timeline` y `N = 10` entradas en `list_directory`, adjuntando siempre `truncated`, `shown`, `total` y `truncation_note`.
- **Deduplicación exclusiva para el modelo:** en `build_timeline`, el mensaje entregado al modelo eleva los campos repetidos de procedencia a un bloque `shared_provenance` y conserva `inodo_ruta` por evento. La traza de sesión (`agent/sessions/*.json`) guarda siempre el objeto completo y sin alterar devuelto por el servidor (`raw_outcome`).
- **Historial acotado:** como máximo **un resultado de herramienta completo** en la ventana (el turno actual); todos los turnos anteriores se compactan mediante un resumen determinista de una línea generado por código (nunca por el modelo).
- **Vigilancia de desbordamiento:** cada vuelta registra `prompt_eval_count` y emite una advertencia explícita en `stderr` y en la traza (`context_warnings`) si supera el 90 % de `num_ctx` (`1843` tokens).

### 4. Declaración explícita de la inyección de constantes de sesión (efecto medible)
El harness vincula e inyecta determinísticamente los parámetros constantes de sesión (`image_path`, `file_path`, `case_id`, `source_id`, `source_hash` y `partition_offset`) en `inject_session_constants`, omitiéndolos del esquema expuesto al modelo y sobreescribiendo cualquier valor que el modelo intentase enviar. Asimismo, omite sentinelas vacías (`""`, `"null"`, `None`) en parámetros opcionales, dejando que cualquier valor no vacío inválido sea rechazado por el servidor MCP.

**Efecto medible declarado:** esta inyección reduce deliberadamente la dificultad de extracción de argumentos respecto a un escenario donde el modelo debiera transcribir rutas absolutas largas o inferir el sector de inicio de la partición (en pruebas previas, `llama3.2:3b` fabricó `partition_offset: 0` sobre MBR, provocando el fallo `Cannot determine file system type` en `fls`). Se documenta aquí como decisión de arquitectura con efecto medible sobre las tasas de éxito del capítulo 4, no como detalle oculto de implementación.

### 5. Condiciones experimentales A, B y C y verificación de `tools` en B
- **Condición A (línea base manual fuera del harness):** `--condition A` imprime la referencia al guion manual fijo (uso directo de TSK/`sha256sum` sin LLM ni servidor MCP) y finaliza con código de salida `2` sin invocar a Ollama ni generar fichero de sesión JSON. La condición A se mide fuera del harness porque evalúa al analista humano con herramientas nativas; forzar su paso por `agent.py` introduciría instrumentación artificial ajena al trabajo manual.
- **Simetría estricta entre Condición B y Condición C:** ambas ejecutan exactamente el mismo harness, el mismo prompt de sistema versionado (`agent/prompts/system_es.md`), el mismo modelo, los mismos hiperparámetros y la misma puerta humana `s/n`. La única variable independiente es la disponibilidad de herramientas (`tools` descubiertas por MCP en C; lista vacía en B).
- **Flag `--non-interactive`:** reservado a pruebas automatizadas; registra `non_interactive: true` y `human_verdict: "auto"` en el JSON de sesión y no escribe dictámenes sintéticos en `decisions.jsonl`. Todo script de análisis experimental debe excluir sesiones con `non_interactive: true`.
- **Verificación empírica de `tools` en Condición B (Llama 3.2):** el 2026-11-30 se comparó en Ollama `/api/chat` con `llama3.2:3b` omitir la clave `"tools"` frente a enviar `"tools": []` sobre el mismo prompt de sistema y pregunta. Ambos produjeron exactamente `prompt_eval_count = 50`, `eval_count = 28` y salida idéntica byte a byte (la plantilla Go de Ollama evalúa `{{ if .Tools }}`, falso para un slice vacío). Se opta por omitir `"tools"` en Condición B por limpieza de payload, con equivalencia verificada.

### 6. Trazabilidad de pruebas negativas en `TimelineResult`
Se añadieron dos campos opcionales retrocompatibles a `TimelineResult` (`provenance: Provenance | None = None` y `rpc_call_id: str | None = None`), rellenados por el servidor incluso cuando `events == []`. Una línea temporal vacía constituye prueba negativa pericial y requiere `rpc_call_id` correlacionable con `audit.jsonl` para satisfacer el OE3.

### 7. Unificación de la cadena de dictámenes (`src/forensic_mcp/decisions.py`)
Se extrajo la cadena criptográfica desde `ui_server.py` a `src/forensic_mcp/decisions.py`, combinando `threading.RLock` con bloqueo de fichero entre procesos mediante `fcntl.flock` (con importación protegida que degrada a bloqueo en proceso en Windows, donde `fcntl` no existe). `ui_server.py` re-exporta las funciones y conserva intactas las 8 claves de los registros del panel web.

Los registros originados en el agente CLI permiten `finding_id: null` y se anclan en `rpc_call_id`, `session_id` y `source: "agent"`, bajo el invariante de que al menos uno de `finding_id`, `rpc_call_id` o `session_id` sea no vacío. El algoritmo de hash canónico de `scripts/verify_decisions_chain.py` no cambia y valida cadenas mixtas (panel, agente, panel) sin romper registros previos.

### 8. Prompt versionado y puerta humana determinista
El prompt de sistema reside en [agent/prompts/system_es.md](../../agent/prompts/system_es.md) para permitir su cita literal en la memoria. Dado que no se puede confiar el cumplimiento de reglas duras a un modelo 3B únicamente vía prompt:
- En Condición C, si el modelo emite texto sin haber obtenido al menos un resultado de herramienta válido, el harness bloquea la afirmación (`unbacked_claim_blocked: true`) en código.
- Toda transición crítica (propuesta conclusiva o cierre por abstención) detiene la ejecución, muestra la propuesta junto con los seis campos de procedencia tomados literalmente del servidor y exige dictamen humano `s/n` antes de cerrar la sesión.

### 9. Verificación del hash declarado antes del primer turno
**Riesgo detectado:** en `src/forensic_mcp/tools/metadata.py` (`get_cached_or_compute_image_hash`), cuando el cliente suministra `source_hash`, el servidor lo normaliza y lo devuelve literalmente sin leer la imagen; la única validación previa es sintáctica (`^sha256:[0-9a-f]{64}$` en `Provenance.hash`). Un `--source-hash` erróneo pero bien formado en la CLI quedaría estampado como procedencia no verificada en todas las respuestas y en `audit.jsonl`.

**Solución adoptada en el harness:** al arrancar una sesión en Condición C, si se suministra `--source-hash`, el harness invoca `hash_evidence_file(expected_hash=source_hash)` sobre el cliente `stdio` existente **antes del turno 1** (sin invocar al modelo). Si `verified` no es `True` (o el servidor devuelve error), la sesión se aborta de inmediato con error explícito, código de salida no cero y sin escribir fichero de traza. Si la verificación tiene éxito, se registran `source_hash_verified: true` y `source_hash_verification_rpc_call_id` en el JSON de sesión (manteniendo esa llamada separada de la regla de respaldo de las preguntas del analista).

**Coste medido y alternativa rechazada:** esta verificación implica una lectura secuencial completa de la imagen de 4,87 GB por sesión en Condición C (~65 s en `/mnt/f`), asumible al ejecutarse una sola vez al inicio de la sesión. Se rechazó la alternativa de modificar `get_cached_or_compute_image_hash` en el servidor MCP para no alterar la superficie ya estabilizada de herramientas en v0.5.0.

**Asimetría declarada entre Condición B y Condición C:** en Condición B no existen herramientas MCP, por lo que `--source-hash` no es verificable; sin embargo, la Condición B tampoco emite aserciones de procedencia respaldadas por herramientas sobre la imagen, de modo que esta verificación previa no sesga la comparación experimental entre B y C.

### 10. Verificación de fidelidad del dictamen
**Evidencia empírica de la primera ejecución real:** la sesión piloto `C-20261130T190140Z` —versionada íntegra en [docs/evidence/pilot-C-20261130T190140Z.json](../evidence/pilot-C-20261130T190140Z.json) con `pilot_status: "invalid_for_results"` y `exclude_from_results: true` como prueba empírica del hallazgo— demostró un principio fundamental de la arquitectura: **la procedencia garantiza rastreabilidad hasta la llamada de herramienta, pero no garantiza la veracidad ni la fidelidad literal del texto generado por el modelo**. Pese a contar con los seis campos de procedencia completos y correlacionados 1:1 con `audit.jsonl`, `llama3.2:3b` produjo dos defectos que la puerta humana aprobó:
1. Afirmó completitud («*La lista de contenido del directorio raíz de la imagen forense es la siguiente*») sobre un resultado de `list_directory` marcado explícitamente con `truncated: true`, `shown: 10`, `total: 46` y `truncation_note`.
2. Corrompió el nombre literal de un fichero real del resultado (`ntldr` -> `ntlldr`), además de omitir los backticks.
3. Replicó al inicio de su respuesta el token `s/n` presente en la regla 5 del prompt de sistema (`"s/n\n\n..."`), contaminando `final_proposal`.

**Guardas deterministas incorporadas en el harness:**
1. **Aviso de truncamiento en la pantalla de aprobación humana:** cuando el último resultado de herramienta tiene `truncated: true`, el harness imprime antes de la propuesta `[!] Resultado truncado: se muestran N de M entradas.`. Comunicar el truncamiento al analista es responsabilidad del harness, no del modelo.
2. **Guarda determinista de completitud con reescritura visible (`completeness_claim_guarded`):** si el último resultado tiene `truncated: true` y la propuesta contiene marcadores de completitud (`la siguiente`, `completo`, `todas`, `todo el contenido`, `lista completa`), el harness marca `completeness_claim_guarded: true`, reescribe el encabezado a `Se muestran N de M entradas:`, **muestra etiquetadas ambas versiones (`[TEXTO ORIGINAL DEL MODELO]` y `[TEXTO REESCRITO POR EL HARNESS]`)** para que nunca parezca que el texto reescrito procede íntegramente del modelo, impide la aprobación automática (`bloqueado_completitud` en modo no interactivo) y exige confirmación explícita adicional en terminal.
3. **Validador de fidelidad de ámbito de sesión (`fidelity_violations` frente a `fidelity_unverifiable`) y saneado de prefijos:** `agent/prompts/system_es.md` elimina el token `s/n` y exige rodear con backticks cada nombre de fichero, ruta, inodo o hash citado; `sanitize_proposal_text` elimina cualquier eco residual de `s/n` en `final_proposal`. El validador comprueba cada literal entre backticks contra **todos los resultados de herramienta de la sesión** (no solo el turno corriente, permitiendo citar en T5 un nombre obtenido en T2). Se distinguen explícitamente dos bloqueos:
   - **`fidelity_violations` (prueba de corrupción):** algún literal entre backticks no existe carácter a carácter en los resultados de la sesión (`bloqueado_fidelidad`).
   - **`fidelity_unverifiable` (imposibilidad de verificar):** cierra el rodeo por omisión de backticks; cuando el último resultado contiene entidades nombradas (`list_directory`, `build_timeline`) y la propuesta cita tokens con aspecto de nombre de fichero, ruta, inodo o ítem de lista fuera de backticks (`unverifiable_tokens`), la aprobación se bloquea igualmente (`bloqueado_no_verificable`) con aviso explícito.
   Finalmente, `grounded` en la traza solo vale `true` si hubo respaldo de herramienta, no se activó la guarda de completitud, `fidelity_violations` está vacía y `fidelity_unverifiable` es `false`.

**Limitación restante declarada:** los heurísticos de `fidelity_unverifiable` cubren rutas, ficheros con extensión, nombres NTFS (`$...`), tripletes de inodo, ítems de lista sin backticks y coincidencias exactas o cercanas (distancia de edición <= 2) con entidades de la sesión; afirmaciones puramente semánticas en prosa libre sin nombres de artefacto siguen requiriendo juicio del analista humano.

## Limitaciones conocidas del modelo local y encuadre del RNF2

La re-evaluación documentada en la sección «Reconciliación con firmas reales del servidor (2026-11-30)» de la [ADR-005](005-seleccion-modelo-local-capa-agentica.md) sobre las firmas reales de `list_tools()` evidenció dos límites operativos de `llama3.2:3b` (`15/15` en herramienta correcta, `10/15` en argumentos válidos, media `1,00 s`, dispersión `0,28–3,27 s`):
1. Fabricación de un `expected_hash` sintético en `3/3` ejecuciones de `Q1_hash` al carecer el parámetro opcional de descripción en el esquema Pydantic (rechazado con seguridad por el servidor con `INVALID_INPUT`, lo que valida la necesidad de validación semántica en el servidor también para el modelo adoptado).
2. No determinismo en la generación de argumentos del modelo: en `Q4_tl_prefix`, `llama3.2:3b` emitió `path_prefix: ""` en `2/3` ejecuciones pese a fijar `temperature=0` y `seed=42`.

**Encuadre explícito del RNF2:**
- El determinismo es propiedad exclusiva del servidor MCP y de sus herramientas, demostrada por `test_real_image_build_timeline_determinism` — no del modelo local 3B.
- La generación de argumentos por el modelo no es determinista.
- La reproducibilidad del análisis queda garantizada por la traza de sesión (`agent/sessions/*.json`), que fija los argumentos efectivamente ejecutados y su `rpc_call_id` correlacionado con `audit.jsonl`, y por la puerta humana (`s/n`) registrada en `decisions.jsonl` — no por el modelo.

## Consecuencias

- **Positivas:** separación total de procesos agente/servidor vía `stdio`; cero dependencias nuevas; registro único y verificable de decisiones humanas para panel y CLI; trazabilidad 1:1 hasta `audit.jsonl` incluso en pruebas negativas; control explícito del presupuesto de 2048 tokens.
- **Negativas / Limitaciones:** la ventana de 2048 tokens limita la visibilidad directa del modelo a `N=5` eventos por consulta de línea temporal y `N=10` entradas por listado; en Windows nativo (fuera de WSL), el bloqueo de `decisions.jsonl` queda limitado a concurrencia intraproceso.
