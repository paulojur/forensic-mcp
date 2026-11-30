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

## Limitaciones conocidas del modelo local

La re-evaluación documentada en la nota de corrección de la [ADR-005](005-seleccion-modelo-local-capa-agentica.md) (2026-11-30) sobre las firmas reales de `list_tools()` evidenció dos límites operativos de `llama3.2:3b` (`15/15` en herramienta correcta, `10/15` en argumentos válidos):
1. Fabricación de un `expected_hash` sintético en `Q1_hash` al carecer el parámetro opcional de descripción en el esquema Pydantic (rechazado con seguridad por el servidor con `INVALID_INPUT`).
2. Varianza residual en GPU en `Q4_tl_prefix` (`1/3` válido pese a `temperature=0` y `seed=42`).

Estas limitaciones refuerzan la arquitectura adoptada: el modelo asiste en la selección y síntesis, mientras que la validez de argumentos, el determinismo (RNF2), la procedencia y la aprobación final recaen sobre el servidor MCP, el harness y el perito humano.

## Consecuencias

- **Positivas:** separación total de procesos agente/servidor vía `stdio`; cero dependencias nuevas; registro único y verificable de decisiones humanas para panel y CLI; trazabilidad 1:1 hasta `audit.jsonl` incluso en pruebas negativas; control explícito del presupuesto de 2048 tokens.
- **Negativas / Limitaciones:** la ventana de 2048 tokens limita la visibilidad directa del modelo a `N=5` eventos por consulta de línea temporal y `N=10` entradas por listado; en Windows nativo (fuera de WSL), el bloqueo de `decisions.jsonl` queda limitado a concurrencia intraproceso.
