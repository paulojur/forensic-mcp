# Changelog

Todos los cambios relevantes de este proyecto se documentarán en este fichero.

El formato se basa en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/), y este proyecto sigue [Semantic Versioning](https://semver.org/lang/v2.0.0/).

## [Unreleased]

### Pendiente

- Lectura en solo-lectura de sesiones del agente (`agent/sessions/*.json`) desde el panel web.

## [0.6.2] - 2026-12-09

### Corregido

- `web/app.js`: actualizadas `renderListDirectoryBody` y `renderMetadataBody` para leer la estructura real anidada de `DirectoryListingResult` (`body.listing.entries`, `is_deleted`, `file_type`) e `InodeMetadata` (`standard_information_times`, `is_directory`), manteniendo retrocompatibilidad con *fixtures* anteriores y escape sistemático mediante `escapeHtml(...)`. El esquema MCP expuesto (`docs/schema-exposed.json`) permanece idéntico a `v0.6.0`.

### Añadido

- `tests/test_frontend_rendering.py`: prueba `test_app_js_supports_nested_listing_and_macb_metadata` manteniendo intactas todas las aserciones de renderizado seguro ante XSS.

## [0.6.1] - 2026-12-09

### Corregido

- `scripts/export_findings.py`: corregidos los parámetros enviados a `list_directory` (`dir_inode` en lugar de los parámetros obsoletos `inode`/`path`) y el inodo real de `Documents and Settings` en `hacking-case.dd` (`3671` en lugar de `1165`, oculto anteriormente por validación previa). El esquema MCP expuesto al modelo (`docs/schema-exposed.json`) permanece idéntico a `v0.6.0`.

### Añadido

- `tests/test_export_findings.py`: prueba unitaria de regresión que valida los 13 hallazgos exportados y comprueba las claves emitidas contra el esquema real de `list_tools()`.

## [0.6.0] - 2026-12-04

### Añadido

- Catálogo estático, versionado e inmutable de *scripts* preaprobados (`config/scripts.catalog.json`, `src/forensic_mcp/catalog.py`) y nueva herramienta MCP `run_catalog_script` (RF5) con cinco entradas iniciales: `list_partitions` (`mmls`), `file_type` (`file -b`), `extract_strings` (`strings`), `evt_info` (`evtinfo`) y `evt_export` (`evtexport -m items`).
- Herramienta MCP `parse_activity_log` (RF4) en `src/forensic_mcp/tools/activity_log.py` con registro cerrado de formatos de texto (`drwatson` UTF-16LE con BOM, `brndlog`, `install_plain`) y *backend* `evt` apoyado sobre la entrada `evt_export` del catálogo (sin implementar *parsers* binarios propios).
- Resolución acotada de rutas Windows/POSIX a inodo mediante `ifind -n` con caché por sesión (`src/forensic_mcp/tools/paths.py`, `TSKAdapter.find_inode_by_path`), aceptando rutas como `/` o `/WINDOWS/system32` en `list_directory` y `get_file_metadata` (P1.2).
- Extracción en flujo y lectura acotada de artefactos por inodo en `TSKAdapter` (`extract_inode_to_file`, `read_inode_bytes`) con cálculo simultáneo de SHA-256 y control de *timeout*.
- Proyección compacta en el harness (`src/forensic_mcp/agent.py`) para resultados de `parse_activity_log` (`N=10` entradas) y `run_catalog_script` (`N=20` líneas), preservando el presupuesto de `num_ctx=2048`.
- Variante experimental `B-sin-abstencion` (`agent/prompts/system_es_sin_abstencion.md`, `--condition B-sin-abstencion`) con ablación literal de la regla 5 de abstención explícita y registro de `prompt_file` y `prompt_sha256` en la traza de sesión (P4).
- Nota del *spike* `docs/spikes/P-1-libevt.md`, registro de decisión de arquitectura [ADR-008](docs/adr/008-catalogo-de-scripts-y-registros-de-actividad.md), tabla `[tool.forensic-mcp.system-dependencies]` en `pyproject.toml` (incluyendo `libevt-utils 20200926-1.1build1`) y volcado canónico del esquema expuesto en `docs/schema-exposed.json`.

### Modificado

- Verificación previa al turno 1 de `--source-hash` en `src/forensic_mcp/agent.py`: el harness invoca `hash_evidence_file(file_path, case_id, source_id)` y compara el SHA-256 en tiempo constante (`verify_declared_source_hash`, trazado como `source_hash_verification_method: "harness_sha256_compare"`).
- `scripts/export_findings.py`: comparación local en tiempo constante contra `OFFICIAL_MD5` sin pasar `expected_hash` al servidor.
- Descripciones de esquema de `dir_inode` (`list_directory`) e `inode` (`get_file_metadata`) actualizadas para declarar explícitamente la aceptación de rutas absolutas dentro de la imagen además de inodos.

### Retirado

- Parámetro `expected_hash` retirado del `input_schema` expuesto al modelo en `hash_evidence_file` (P1.1) tras observarse fabricación sistemática de valores vacíos o truncados (`"sha256:"`, `"sha256:1234567890abcdef"`) en modelos pequeños. El parámetro interno de `compute_file_hashes` y los campos de salida de `HashResult` se conservan por compatibilidad interna.

### Seguridad

- Batería de pruebas empíricas contra inyección de comandos en `tests/test_catalog.py` (evidencia de la Tabla 10 de la memoria): rechazo con `INVALID_INPUT` y cero subprocesos lanzados ante identificadores desconocidos, tipos erróneos, valores fuera del dominio admitido y cargas de inyección (`; rm -rf /`, `$(id)`, saltos de línea, *backticks*, `&&`), ejecución estricta con `shell=False` sobre listas `argv` tokenizadas, *timeout* forzoso (`CATALOG_TIMEOUT`) y confinamiento de directorios temporales fuera de la raíz de evidencias (`READ_ONLY_VIOLATION`).
- Regla `*.pdf` añadida a `.gitignore` para impedir el versionado accidental de la memoria del TFM (R8).

## [0.5.0] - 2026-11-30

### Añadido

- Capa agéntica CLI (`scripts/agent.py`, `src/forensic_mcp/agent.py`) para las condiciones experimentales A (guion manual, salida 2), B (modelo sin herramientas, harness simétrico) y C (modelo local `llama3.2:3b` sobre el servidor MCP).
- Cliente MCP estándar por transporte `stdio` (`src/forensic_mcp/mcp_client.py`) con descubrimiento dinámico de herramientas (`list_tools()`), proyección compacta de esquemas para `num_ctx=2048` e inyección determinista de constantes de sesión en el harness.
- Cliente HTTP mínimo sobre `urllib` de biblioteca estándar con validación estricta de bucle local (RNF1) y política de presupuesto de contexto (`N=5` en `build_timeline`, `N=10` en `list_directory`, deduplicación `shared_provenance` exclusiva para el modelo, resúmenes deterministas de turnos previos y alerta al superar el 90 % de `num_ctx`).
- Prompt de sistema versionado en castellano en `agent/prompts/system_es.md`, puerta humana obligatoria `s/n` en terminal (más `--non-interactive` marcado con `human_verdict: "auto"` para pruebas) y bloqueo en código de afirmaciones sin respaldo de herramienta.
- Módulo compartido `src/forensic_mcp/decisions.py` con `RLock` y `fcntl.flock` entre procesos (degradación documentada en Windows) que unifica el registro de dictámenes de panel y agente en `decisions.jsonl` manteniendo compatibilidad total con `scripts/verify_decisions_chain.py`.
- Campos opcionales retrocompatibles `provenance` y `rpc_call_id` en la raíz de `TimelineResult` para trazabilidad de pruebas negativas (`events == []`), documentados en la sección 2.4 de `docs/frontend-contract.md`.
- Re-ejecución de `scripts/mini-benchmark.py` con las firmas reales descubiertas por `list_tools()` y reconciliación consolidada en una única sección de [ADR-005](docs/adr/005-seleccion-modelo-local-capa-agentica.md) («Reconciliación con firmas reales del servidor (2026-11-30)»): retirada literal de la frase de dispersión/RNF2, encuadre metodológico de no comparabilidad (primera medición válida), descomposición de los 5 fallos (`3` en `Q1_hash`, `2` en `Q4_tl_prefix`), definición de argumento válido, encuadre del RNF2 en servidor + traza + puerta humana, validación empírica de `INVALID_INPUT` sobre el modelo adoptado y comando para regenerar `bench_raw.json`/`bench_raw.csv`.
- Registro de decisión de arquitectura [ADR-007](docs/adr/007-capa-agentica-cli-mcp-stdio.md) (alineada con el encuadre del RNF2 y decisión 9 sobre verificación de `--source-hash` antes del turno 1) y 18 nuevas pruebas automatizadas (`tests/test_mcp_stdio_client.py`, `tests/test_agent.py` y pruebas de cadena mixta en `tests/test_decisions_chain.py`).
- Verificación obligatoria previa al turno 1 de `--source-hash` en Condición C mediante `hash_evidence_file(expected_hash=...)` sobre `stdio` (aborta con salida no cero y sin traza si `verified != True`; registra `source_hash_verified: true` y `source_hash_verification_rpc_call_id` cuando coincide).
- Guardas deterministas de fidelidad del dictamen en el harness (`src/forensic_mcp/agent.py`, `agent/prompts/system_es.md`, [ADR-007](docs/adr/007-capa-agentica-cli-mcp-stdio.md) decisión 10 revisada): el harness anota y nunca edita la propuesta del modelo; estado `[estado] Se muestran N de M entradas (resultado truncado).`, aviso de completitud sin reescritura ni bloqueo (`completeness_claim_flagged`, incluyendo `los siguientes`), taxonomía de tres niveles para tokens fuera de backticks (coincidencia exacta -> `formatting_notes`, distancia <= 2 -> `fidelity_violations` bloqueo duro sin override, sin coincidencia -> `fidelity_unverifiable` bloqueo con override explícito y nota obligatoria), orden fijo en terminal (`[estado]` -> `[!]` -> `[verificación]` -> propuesta), trazado `guard_blocked` + `exclude_from_results` para sesiones bloqueadas y evidencia piloto versionada en `docs/evidence/pilot-C-20261130T190140Z.json`.

## [0.4.1] - 2026-11-30

### Seguridad

- Endurecimiento del renderizado de `web/app.js`: la evidencia se trata como dato, nunca como marcado. Se escapan los valores restantes de `findings.json` interpolados en plantillas y `escapeHtml` trata uniformemente los valores no nulos.
- Nuevo `tests/test_frontend_rendering.py` (payload `<img src=x onerror=alert(1)>` como texto, auditoría estática de interpolaciones y prohibición de sumideros HTML alternativos).

### Añadido

- Línea de apoyo de 12 px bajo el título de cada una de las tres zonas del panel.
- Estados vacíos con instrucción: sin resultados tras filtrar, sin hallazgo seleccionado y `findings.json` ausente o mal formado (con el comando completo de `scripts/export_findings.py`).
- Bloque colapsable «Guía de lectura de la procedencia» con `<details>` nativo, sin JavaScript ni estado, que aclara que la fecha de 2004 es la del artefacto y la de la procedencia la del acto pericial.
- Prueba que falla si `web/` usa `localStorage`, `sessionStorage` o `indexedDB`.

### Modificado

- Solo texto visible y estructura estática de `web/`; backend, herramientas, `Provenance` y contrato de seguridad intactos.

## [0.4.0] - 2026-11-13

### Añadido

- Servidor backend HTTP local (`src/forensic_mcp/ui_server.py`) sobre biblioteca estándar (`http.server.ThreadingHTTPServer`) y Pydantic, con enlace exclusivo a bucle local (`127.0.0.1`), denegación estricta de `0.0.0.0`, verificación de cabeceras `Origin`/`Host`, restricción de `Content-Type: application/json` y límite duro de payload a 8 KB.
- Interfaz web pericial estática y 100% desconectada en `web/` (`index.html`, `styles.css`, `app.js`) sin frameworks, sin empaquetadores ni dependencias externas, con paleta estricta de 7 colores, layout de 3 columnas (conversación técnica reservada, listado de hallazgos y detalle pericial) y métricas dinámicas de completitud de procedencia.
- Persistencia de dictámenes de analista con cadena criptográfica de hashes (*tamper-evident hash chain*) en `decisions/decisions.jsonl` protegida por cerrojo de concurrencia y aislamiento fuera de la raíz de evidencia.
- Script verificador de integridad de cadena `scripts/verify_decisions_chain.py` con validación de índices contiguos, encadenamiento y recálculo canónico de SHA-256.
- Script exportador `scripts/export_findings.py` que genera `web/findings.json` invocando las herramientas del servidor MCP (`server.call_tool`), garantizando correlación 1:1 con `audit.jsonl` a través de `rpc_call_id` y cotejo con el cuestionario oficial de NIST CFREDS.
- Especificación técnica formal de esquemas y contratos de API en `docs/frontend-contract.md`.
- Registro de decisión de arquitectura [ADR-006](docs/adr/006-backend-local-e-interfaz-offline.md).
- Suite de pruebas ampliada con 11 nuevos casos de prueba automatizados: seguridad del servidor HTTP local (`tests/test_ui_server_security.py`), verificación y detección de adulteración en la cadena de dictámenes (`tests/test_decisions_chain.py`) y verificación de aislamiento estricto sin red en los ficheros estáticos (`tests/test_frontend_offline.py`).
- Corrección de rutas absolutas codificadas en `tests/test_metadata.py` y `tests/test_timeline.py` para leer `FORENSIC_MCP_TEST_IMAGE` con omisión controlada mediante `skipif`, cumpliendo el requisito RNF3.

## [0.3.1] - 2026-11-13

### Corregido

- Corrección semántica en `build_timeline`: el campo `provenance.timestamp_utc` registra ahora el instante en que se ejecuta la llamada de análisis (`utc_now_iso()`), calculado una única vez por llamada, alineándose con la semántica del resto de herramientas del servidor y con la ADR-003.
- Preservación íntegra del timestamp del artefacto en el campo `TimelineEvent.timestamp_utc`.
- Formalización y prueba de la separación entre el determinismo analítico (contenido de los eventos y orden cronológico idénticos ante llamadas repetidas, RNF2) y los metadatos de auditoría (que varían por diseño entre llamadas).
- Nueva prueba `test_real_image_build_timeline_provenance_audit_distinction` que verifica que dos llamadas idénticas devuelven marcas de auditoría distintas pero contenido analítico idéntico.

## [0.3.0] - 2026-11-13

### Añadido

- Herramienta MCP `build_timeline` (RF3) para generación, filtrado en flujo y paginación determinista de líneas temporales forenses basadas en el formato *bodyfile* de The Sleuth Kit (`fls -m`).
- Procesamiento en flujo (*streaming*) de eventos que evita materializar ficheros o estructuras completas en memoria (filtrado al vuelo por intervalo temporal UTC, prefijo de ruta, tipo de marca MACB e inclusión de eliminados).
- Ordenación determinista estricta (cronológica ascendente con desempate por inodo, ruta y tipo de marca) que asegura idéntico resultado ante ejecuciones repetidas (RNF2).
- Tratamiento seguro de nombres de fichero con caracteres de separación (`|`) y marcas temporales indefinidas (timestamp `<= 0` excluido de la línea temporal sin conversión a 1970).
- Registro de decisión de arquitectura [ADR-004](docs/adr/004-linea-temporal-bodyfile-tsk-frente-a-plaso.md) que justifica el uso de TSK bodyfile en lugar de Plaso para la fase de triaje.
- Suite de pruebas ampliada a 36 casos con validación de empates de timestamp, pipes en nombres, filtros temporales y pruebas de integración sobre la imagen real.

## [0.2.1] - 2026-11-12

### Añadido

- Clave de caché en memoria compuesta por ruta absoluta, tamaño en bytes y `mtime` en nanosegundos para evitar lecturas de procedencia obsoleta.
- Pruebas unitarias de invalidación de caché ante modificaciones de `mtime` y tamaño de fichero.
- Comprobación en arranque de si `FORENSIC_MCP_EVIDENCE_ROOT` tiene permisos de escritura, registrando advertencia en `audit.jsonl`.
- Registro de decisión de arquitectura [ADR-003](docs/adr/003-procedencia-y-cache.md) (semántica de procedencia, caché compuesta y solo lectura en 3 capas).
- Documentación explícita de la semántica del campo `hash` (SHA-256 de la imagen como artefacto de origen) en código y README.

## [0.2.0] - 2026-11-12

### Añadido

- Adaptador The Sleuth Kit (`TSKAdapter`) con ejecución segura (`subprocess` sin *shell*), control de *timeout* configurable y detección de binarios no instalados (`TSK_NOT_INSTALLED`, `TSK_TIMEOUT`).
- Validación de integridad de geometría MBR en `mmls` (`IMAGE_GEOMETRY_TRUNCATED`) para detectar imágenes truncadas o incompletas frente al tamaño real del fichero.
- Herramienta MCP `get_file_metadata` (RF2) para extracción de metadatos normalizados de inodo (MACB UTC, tamaños real y alocado, atributos/streams y *flags*) con bloque de procedencia de 6 campos.
- Herramienta MCP `list_directory` (RF2) con listado paginado determinista (`limit`, `offset`) basado en `fls` no recursivo.
- Salidas reales de TSK guardadas como texto en `tests/fixtures/tsk/` para pruebas de *parsing* desacopladas del entorno.
- Pruebas unitarias de *parsers* y pruebas de integración contra la imagen real `hacking-case.dd`.

## [0.1.0] - 2026-11-12

### Añadido

- Servidor MCP base sobre transporte `stdio` usando el SDK oficial de Python (`mcp>=2.3.0`).
- Herramienta `hash_evidence_file` para cálculo en flujo y verificación de hashes MD5 y SHA-256.
- Modelo central de procedencia `Provenance` con los seis campos obligatorios (`case_id`, `source_id`, `hash`, `inodo_ruta`, `timestamp_utc`, `rpc_call_id`).
- Registro de auditoría `AuditLogger` en formato JSONL *append-only* aislado de la carpeta de evidencias.
- Guardián de lectura exclusiva `open_evidence_readonly` con apertura `os.O_RDONLY` y rechazo explícito de modos de escritura.
- Suite de 13 pruebas con `pytest`, incluyendo *fixture* `.dd` sintética, contraste con `sha256sum`, bloqueo de *sockets* y validación de errores estructurados.
- Registros de decisiones de arquitectura [ADR-001](docs/adr/001-lectura-directa-de-la-imagen.md) (lectura directa) y [ADR-002](docs/adr/002-separacion-de-evidencia-y-codigo.md) (separación entre evidencia y código).

[Unreleased]: https://github.com/paulojur/forensic-mcp/compare/v0.6.2...HEAD
[0.6.2]: https://github.com/paulojur/forensic-mcp/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/paulojur/forensic-mcp/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/paulojur/forensic-mcp/compare/v0.5.2...v0.6.0
[0.5.0]: https://github.com/paulojur/forensic-mcp/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/paulojur/forensic-mcp/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/paulojur/forensic-mcp/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/paulojur/forensic-mcp/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/paulojur/forensic-mcp/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/paulojur/forensic-mcp/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/paulojur/forensic-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/paulojur/forensic-mcp/releases/tag/v0.1.0
