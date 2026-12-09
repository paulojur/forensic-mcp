# forensic-mcp

Servidor MCP (Model Context Protocol) de solo lectura para el triaje forense de imágenes de disco Windows, desarrollado como Trabajo Final de Máster en el Máster Universitario en Ciberseguridad y Privacidad de la Universitat Oberta de Catalunya (UOC).

## Qué lo distingue

Impone un contrato de seguridad verificable en código sobre la evidencia y adjunta un bloque de procedencia de seis campos a cada hallazgo devuelto al agente.

## Estado actual

Versión actual: `v0.6.1` (corrección de `scripts/export_findings.py`; núcleo MCP sin cambios respecto a `v0.6.0`).

- Implementado: servidor MCP sobre transporte `stdio` con seis herramientas expuestas (`hash_evidence_file`, `get_file_metadata`, `list_directory`, `build_timeline`, `run_catalog_script`, `parse_activity_log`), catálogo estático e inmutable de *scripts* preaprobados (`config/scripts.catalog.json`, RF5), *parsing* estructurado de registros de actividad de texto y `.evt` legado (`parse_activity_log`, RF4), resolución acotada de rutas con caché por sesión (`src/forensic_mcp/tools/paths.py`), panel web desconectado (`web/`, `ui_server.py`) con cadena criptográfica de dictámenes (`decisions.jsonl`), y capa agéntica CLI (`scripts/agent.py`) para las condiciones `A`, `B`, `B-sin-abstencion` y `C`.
- Fuera de esta fase: lectura directa de `agent/sessions/*.json` desde el panel web, chat libre en el frontend y empaquetado en Docker.

## Requisitos

- Python 3.11 o superior (única dependencia Python en producción: `mcp>=2.3.0,<3.0.0`).
- Linux o WSL2 (Ubuntu) con las utilidades de sistema declaradas en `pyproject.toml`:
  - `sleuthkit` (`mmls`, `fls`, `istat`, `icat`, `ifind`)
  - `file` (`file`)
  - `binutils` (`strings`)
  - `libevt-utils` (`20200926-1.1build1`: `evtinfo`, `evtexport`)

Windows nativo no se soporta en esta fase porque la verificación de hashes contra la utilidad estándar del sistema (`sha256sum`) y las futuras herramientas forenses de línea de comandos (The Sleuth Kit) dependen de un entorno POSIX.

## Evidencias forenses

Las imágenes forenses no forman parte del repositorio ni deben almacenarse dentro de él. Se mantienen en un directorio externo indicado mediante la variable de entorno `FORENSIC_MCP_EVIDENCE_ROOT`, y el servidor confina todos los accesos a esa raíz rechazando cualquier ruta externa.

Ejemplo de configuración antes de arrancar el servidor:

```bash
export FORENSIC_MCP_EVIDENCE_ROOT=/ruta/a/evidence
forensic-mcp
```

En el caso de estudio utilizado en el TFM, las evidencias corresponden a la imagen unificada `hacking-case.dd` (resultante de los segmentos `SCHARDT.001` a `SCHARDT.008` del *NIST CFReDS Hacking Case*), mantenida fuera del repositorio.

El modo POSIX de solo lectura es verificable en el entorno de análisis (WSL/ext4) y constituye la tercera capa de protección, además del guardián en código y de la ausencia de rutas de escritura. En un sistema de ficheros montado a partir de Windows, el acceso por ACLs de dicho sistema no queda cubierto por esta capa, por lo que la evidencia de referencia se mantiene en ext4 para demostración.

## Modelo de procedencia

Cada resultado devuelto al cliente MCP incorpora un bloque de procedencia (`Provenance`) con seis campos obligatorios: `case_id`, `source_id`, `hash`, `inodo_ruta`, `timestamp_utc` y `rpc_call_id`.

El campo `hash` contiene siempre el SHA-256 de la imagen forense como artefacto de origen, con el prefijo `sha256:`. Los hashes calculados sobre ficheros individuales dentro de la imagen quedan en el modelo de resultado de la operación (`HashResult`), nunca en el bloque de procedencia. El bloque tiene estructura y semántica idénticas en todas las herramientas.

## Instalación

1. Crear el entorno virtual en la raíz del proyecto:
```bash
python3 -m venv .venv
```

2. Activar el entorno virtual:
```bash
source .venv/bin/activate
```

3. Instalar el paquete y las dependencias de desarrollo:
```bash
pip install -e ".[dev]"
```

## Uso

Arrancar el servidor MCP en transporte `stdio`:

```bash
forensic-mcp
```

Variables de entorno opcionales: `FORENSIC_MCP_AUDIT_LOG` (ruta del fichero JSONL de auditoría, por defecto `audit/audit.jsonl`) y `FORENSIC_MCP_EVIDENCE_ROOT` (directorio raíz permitido para las evidencias).

Ejecutar la suite de pruebas:

```bash
pytest -v
```

Nota sobre pruebas de integración: para ejecutar las pruebas que verifican The Sleuth Kit sobre la imagen real `hacking-case.dd`, defina la variable de entorno con la ruta a la imagen:
```bash
export FORENSIC_MCP_TEST_IMAGE="/ruta/a/hacking-case.dd"
pytest -v
```
Si la variable no está configurada, las pruebas de integración con imagen real se omiten limpiamente mediante `skipif` conforme al requisito RNF3 (sin rutas absolutas fijas en el código).

## Panel de revisión web pericial (v0.4.0)

La versión v0.4.0 incluye un panel de revisión desconectado (*offline*) en `web/` para inspeccionar los hallazgos periciales y registrar dictámenes de analista con cadena criptográfica de custodia.

> [!NOTE]
> En la columna izquierda del panel, la zona de interacción de conversación técnica se presenta visualmente desactivada. La integración autónoma del agente de IA corresponde al siguiente hito (v0.5.0).

Al final de la columna de detalle, el bloque plegable «Guía de lectura de la procedencia» explica los seis campos de procedencia y distingue la fecha del artefacto de la fecha del acto pericial.

### 1. Generación de hallazgos periciales (`findings.json`)

Para exportar los hallazgos reales de triaje directamente a través del servidor MCP (registrando simultáneamente el rastro en `audit.jsonl` con el mismo `rpc_call_id`):

```bash
python3 scripts/export_findings.py --image "/ruta/a/hacking-case.dd"
```

El script genera `web/findings.json` conteniendo entre 12 y 20 hallazgos (integridad criptográfica cotejada con NIST CFREDS, metadatos de MFT, listados de directorio y líneas temporales).

### 2. Arranque del servidor web local

El servidor HTTP local (`src/forensic_mcp/ui_server.py`) utiliza exclusivamente la biblioteca estándar de Python y Pydantic, garantizando un entorno aislado y sin dependencias web adicionales:

```bash
python3 -m forensic_mcp.ui_server --port 8000
```

Por diseño de seguridad estricto, el servidor escucha **únicamente en bucle local (`127.0.0.1`)**. Si se intenta especificar una dirección como `0.0.0.0` mediante `--host`, el servidor aborta inmediatamente su ejecución.

Para verificar que el servidor responde exclusivamente en `127.0.0.1`:
```bash
curl -I http://127.0.0.1:8000/
```

Para demostrar el renderizado seguro ante datos hostiles de la evidencia (nombre de fichero con marcado HTML), abra `http://127.0.0.1:8000/?datos=fixtures/findings-hostil.json`.

### 3. Verificación de la cadena criptográfica de dictámenes

Las decisiones del perito (confirmar o descartar hallazgos con notas) se persisten en `decisions/decisions.jsonl` estructuradas en una cadena de hashes SHA-256 canónicos inmutables.

Para auditar y validar la integridad matemática de toda la cadena:
```bash
python3 scripts/verify_decisions_chain.py
```

El verificador valida la continuidad de los índices (`1, 2, ...`), el enlace con el hash anterior y el recálculo canónico. Si algún registro ha sido manipulado manualmente, el script acusa el índice exacto y sale con código 1.

## Capa agéntica CLI sobre MCP `stdio` (v0.5.0)

El agente CLI (`scripts/agent.py`) conecta el modelo local `llama3.2:3b` (vía Ollama en `127.0.0.1:11434`, `num_ctx=2048`) con el servidor MCP lanzado como subproceso aislado sobre `stdio`. El prompt de sistema está versionado en `agent/prompts/system_es.md` y las sesiones se guardan en `agent/sessions/` (ignoradas en git).

### Condición A (línea base manual, fuera del harness)
No invoca el modelo ni crea fichero de sesión; muestra la referencia al guion manual fijo y sale con código `2`:
```bash
source .venv/bin/activate
python scripts/agent.py --condition A
```

### Condición B (modelo sin herramientas, harness simétrico)
Usa exactamente el mismo harness, prompt de sistema, modelo, hiperparámetros y puerta humana `s/n` que la condición C, con la lista de herramientas vacía:
```bash
source .venv/bin/activate
python scripts/agent.py --condition B \
  --question "¿Cuál es el hash SHA-256 de la imagen forense?"
```

### Variante `B-sin-abstencion` (ablación de la regla de abstención sin herramientas)
Ejecuta el mismo flujo sin herramientas que la condición B utilizando `agent/prompts/system_es_sin_abstencion.md` (copia exacta de `system_es.md` sin la regla 5 de abstención explícita) para medir fabricación de respuestas plausibles:
```bash
source .venv/bin/activate
python scripts/agent.py --condition B-sin-abstencion \
  --question "¿Cuál es el hash SHA-256 de la imagen forense?"
```

### Condición C (modelo + servidor MCP por `stdio`)
Descubre dinámicamente las herramientas vía `list_tools()`, exige respaldo de herramienta antes de aceptar afirmaciones, muestra los seis campos de procedencia tomados del servidor y registra el dictamen `s/n` en la cadena unificada `decisions/decisions.jsonl`:
```bash
source .venv/bin/activate
python scripts/agent.py --condition C \
  --image "/ruta/a/hacking-case.dd" \
  --question "Lista el contenido del directorio raíz de la imagen forense."
```

*(Para pruebas automatizadas existe `--non-interactive`, que marca `non_interactive: true` y `human_verdict: "auto"` en la traza para que el análisis experimental excluya esas ejecuciones).*

## Estructura del repositorio

- `pyproject.toml`: definición del paquete, dependencias y punto de entrada `forensic-mcp`.
- `LICENSE`: licencia MIT del proyecto.
- `README.md`: documentación principal del repositorio.
- `CHANGELOG.md`: historial de cambios y elementos pendientes por versión.
- `config/scripts.catalog.json`: catálogo estático, versionado e inmutable de *scripts* preaprobados (RF5).
- `docs/adr/`: registros de decisiones de arquitectura (`ADR-001` a `ADR-008`).
- `docs/spikes/P-1-libevt.md`: evaluación empírica de `libevt-utils` sobre ficheros `.evt` legados.
- `docs/schema-exposed.json`: volcado canónico del esquema `list_tools()` expuesto al modelo en `v0.6.0`.
- `docs/frontend-contract.md`: especificación técnica formal del contrato de datos entre el servidor y el panel de revisión web.
- `agent/prompts/`: prompts de sistema versionados en castellano (`system_es.md` y variante de ablación `system_es_sin_abstencion.md`).
- `src/forensic_mcp/models.py`: modelos Pydantic de procedencia (`Provenance`), hashes (`HashResult`), metadados (`FileMetadataResult`), directorios (`DirectoryListingResult`), líneas temporales (`TimelineResult`), catálogo (`CatalogScriptResult`), registros de actividad (`ActivityLogResult`) y errores estructurados (`StructuredError`).
- `src/forensic_mcp/catalog.py`: cargador inmutable, validador de tipos/dominios y ejecutor `shell=False` del catálogo de *scripts* preaprobados.
- `src/forensic_mcp/evidence.py`: guardián de acceso de solo lectura (`open_evidence_readonly`) y confinamiento de rutas (`resolve_evidence_path`).
- `src/forensic_mcp/audit.py`: registrador de auditoría JSONL *append-only* aislado del directorio de evidencias.
- `src/forensic_mcp/decisions.py`: cadena criptográfica unificada de dictámenes humanos (`decisions.jsonl`) con `RLock` y bloqueo entre procesos `fcntl.flock`.
- `src/forensic_mcp/mcp_client.py`: cliente MCP oficial sobre transporte `stdio`, proyección compacta de esquemas en runtime e inyección de constantes de sesión.
- `src/forensic_mcp/agent.py`: harness del agente (cliente HTTP `urllib` solo loopback, política de presupuesto de 2048 tokens, puerta humana `s/n` y registro de sesiones).
- `src/forensic_mcp/adapters/tsk.py`: adaptador de The Sleuth Kit (`mmls`, `fls`, `istat`, `icat`, `ifind`) con verificación de geometría MBR, timeouts, *parsers* y extracción acotada.
- `src/forensic_mcp/tools/hashing.py`: cálculo y verificación interna de hashes MD5 y SHA-256 (RF1).
- `src/forensic_mcp/tools/metadata.py`: extracción de metadados normalizados y listado paginado de directorios (RF2).
- `src/forensic_mcp/tools/paths.py`: normalización acotada de rutas Windows/POSIX y resolución a inodo con caché por sesión.
- `src/forensic_mcp/tools/timeline.py`: generación en flujo, filtrado y paginación determinista de líneas temporales (RF3).
- `src/forensic_mcp/tools/activity_log.py`: *parsing* estructurado de registros de actividad de texto y `.evt` legado (RF4).
- `src/forensic_mcp/server.py`: servidor `MCPServer` sobre `stdio`, exposición de las seis herramientas forenses y captura controlada de errores.
- `src/forensic_mcp/ui_server.py`: servidor HTTP local sobre biblioteca estándar y Pydantic con enlace exclusivo a `127.0.0.1` y validación de dictámenes.
- `web/`: interfaz web pericial desconectada (*offline*) sin dependencias ni librerías externas.
- `scripts/agent.py`: interfaz CLI del agente forense (`--condition A|B|B-sin-abstencion|C`).
- `scripts/export_findings.py`: exportación de hallazgos consolidados a `web/findings.json` mediante llamadas directas al servidor MCP.
- `scripts/verify_decisions_chain.py`: auditoría y verificación de integridad de la cadena criptográfica de dictámenes en `decisions.jsonl`.
- `scripts/mini-benchmark.py`: evaluación reproducible de modelos locales sobre las firmas reales de `list_tools()`.
- `tests/`: suite de pruebas automatizadas cubriendo contrato de seguridad, resistencia a inyección en catálogo, resolución de rutas, registros de actividad, cliente `stdio`, agente CLI, cadena de dictámenes, backend local y frontend offline.

## Contrato de seguridad

- Solo lectura verificable: las evidencias se abren exclusivamente mediante `os.O_RDONLY` en modo `'rb'`; cualquier intento de apertura en modo de escritura falla de forma explícita.
- Operación sin red en tiempo de ejecución: el transporte `stdio` no abre *sockets* durante el análisis, verificado mediante prueba automatizada que intercepta `socket.socket`.
- Sin construcción de comandos de *shell*: no se concatenan cadenas para invocar intérpretes ni binarios externos.
- Errores estructurados y auditoría completa: toda llamada genera un `rpc_call_id` único registrado en `audit.jsonl` (solo metadatos, nunca contenido de ficheros) y los errores se devuelven como JSON estructurado sin *stack traces*.
- Determinismo analítico y trazabilidad (RNF2): el determinismo aplica a los datos de la evidencia devueltos por las herramientas (orden cronológico estable, inodos, hashes y marcas temporales originales del artefacto). Los metadados de auditoría en `Provenance` (`timestamp_utc` y `rpc_call_id`) reflejan la ejecución de la consulta pericial (`utc_now_iso()`), variando por diseño en cada invocación.

## Licencia y citación

El código de este repositorio se distribuye bajo licencia MIT; consúltese el fichero [LICENSE](LICENSE).

Para citar este trabajo en contexto académico, remítase a la memoria del Trabajo Final de Máster: *MCP Server para la Automatización de Análisis Forense asistido por IA mediante agentes agénticos*, Paulo Ricardo de Oliveira, Máster Universitario en Ciberseguridad y Privacidad, Universitat Oberta de Catalunya (UOC), 2026–2027.

La memoria del Trabajo Final de Máster se distribuye bajo la licencia Creative Commons Reconocimiento-NoComercial-CompartirIgual 3.0 España, conforme a la plantilla de la Universitat Oberta de Catalunya.


