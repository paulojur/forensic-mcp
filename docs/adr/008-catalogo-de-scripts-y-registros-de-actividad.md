# ADR-008: Catálogo inmutable de scripts preaprobados, correcciones de contrato, registros de actividad y variante sin abstención

- **Estado:** Aceptada
- **Fecha:** 2026-12-04

## Contexto

Antes de congelar el sistema para la campaña experimental definitiva (`v0.6.0`), el núcleo forense debía cerrar cuatro brechas identificadas entre el diseño declarado en la memoria (OE2, secciones 2.2, 2.3 y Tabla 10) y el estado real en `v0.5.2`:

1. **Catálogo de *scripts* preaprobados (RF5):** el contrato de seguridad declara que el agente nunca compone comandos libres y únicamente invoca identificadores de un catálogo estático, versionado e inmutable con parámetros tipados.
2. **Fricciones empíricas en el contrato de interfaz (P1):** en ejecuciones previas con `llama3.2:3b`, el modelo fabricó cadenas mal formadas para `expected_hash` (`"sha256:"`, `"sha256:1234567890abcdef"`) en `hash_evidence_file` e intentó pasar rutas (`NTLDR`, `C:\Windows\System32`, `/dev/sda1`, `/`) donde `list_directory` y `get_file_metadata` exigían un inodo numérico.
3. **Registros estructurados de actividad (RF4):** faltaba `parse_activity_log` tanto para registros de texto de Windows (`drwtsn32.log`, `brndlog.txt`, registros de instalación/mantenimiento) como para registros binarios legados `.evt` (`SysEvent.Evt`, `AppEvent.Evt`).
4. **Ablación de la regla de abstención en Condición B (P4):** se requiere medir empíricamente la tasa de fabricación de respuestas plausibles sin herramientas cuando se suprime exclusivamente la instrucción explícita de abstención.

## Decisiones

### 1. Catálogo estático, versionado e inmutable (`config/scripts.catalog.json`, `src/forensic_mcp/catalog.py`)
- El fichero `config/scripts.catalog.json` se carga **una sola vez** al instanciar el servidor (`create_server`), calculando su huella `catalog_sha256` y congelando todas sus estructuras (`dataclass(frozen=True)`, tuplas y `MappingProxyType`).
- Se prohíben los parámetros de texto libre en el catálogo: el cargador rechaza en el arranque (`ValueError`) cualquier tipo distinto de `inode` (validado con `validate_inode_format`), `integer` (restringido a una lista cerrada `allowed`, rechazando `bool` y `str`) o `enum` (diccionario cerrado de claves simbólicas a *flags* concretos).
- Asimismo, se valida en el arranque que `argv[0]` pertenezca a `DEFAULT_ALLOWED_BINARIES` (`mmls`, `file`, `strings`, `evtinfo`, `evtexport`) y que toda llave `{...}` ocupe un token completo correspondiente a un *placeholder* conocido, impidiendo interpolaciones parciales o división de tokens.
- La ejecución (`run_catalog_script`) utiliza siempre `subprocess.Popen(..., shell=False)` con entorno mínimo (`PATH`, `LC_ALL=C`), `stdin=DEVNULL`, *timeout* acotado (`CATALOG_TIMEOUT`) y recorte determinista por bytes y líneas.
- Cuando un *script* requiere operar sobre un fichero interno de la imagen (`materialize: "inode"`), el inodo se extrae con `icat` a un `TemporaryDirectory` verificado explícitamente para residir fuera de `evidence_root` y de `image_path.parent` (`READ_ONLY_VIOLATION` en caso contrario), devolviendo `artifact_sha256` y sustituyendo la ruta temporal por `<materialized:inode:N>` en `argv_executed`.

### 2. Correcciones del contrato de interfaz (ruptura declarada de comparabilidad con campañas previas)
- **Retirada de `expected_hash` en `hash_evidence_file`:** se elimina del `input_schema` expuesto por `list_tools()`. La verificación de `--source-hash` pasa a ejecutarse íntegramente en el harness antes del turno 1 mediante `verify_declared_source_hash` (`hmac.compare_digest`).
- **Aceptación de rutas además de inodos (`src/forensic_mcp/tools/paths.py`):** `dir_inode` en `list_directory` e `inode` en `get_file_metadata` (así como `log_path` en `parse_activity_log`) aceptan tanto inodos (`128`, `3662-128-3`) como rutas Windows o POSIX (`C:\Windows\System32`, `/WINDOWS/system32`, `/`, `NTLDR`). `normalize_image_path` impone longitud máxima de 512 caracteres, profundidad máxima de 32 componentes y rechazo sin subproceso de segmentos relativos (`.`/`..`), caracteres de control, *backticks* y comodines. `PathResolver` resuelve rutas mediante `ifind -n` y mantiene una caché acotada por sesión (1024 entradas).

### 3. Parsing estructurado de registros de actividad (`parse_activity_log`, RF4)
- `log_format` se restringe a un registro cerrado (`drwatson`, `brndlog`, `install_plain`, `evt`), rechazando cualquier formato desconocido con `INVALID_INPUT` sin lanzar subprocesos.
- **Nivel 1 (texto, sin dependencias nuevas):** `decode_text_log` detecta BOM UTF-16LE/BE y UTF-8-SIG, rechaza binarios por presencia de bytes nulos o > 1 % de caracteres de control (`NOT_TEXT_FILE`), y preserva las marcas temporales originales como `local_naive` (sin inventar huso horario sobre registros locales).
- **Nivel 2 (`.evt` legado sobre `libevt-utils`):** tras superar el [Spike P-1](../spikes/P-1-libevt.md), el formato `evt` verifica la firma mágica `LfLe` en los bytes `4..8` (`LOG_FORMAT_MISMATCH` si falta) e invoca internamente la entrada `evt_export` del catálogo (`evtexport -m items`), normalizando su salida textual a `ActivityLogEntry` con marcas `timestamp_kind="utc"` (sufijo `Z`). En ningún caso se implementa un *parser* propio del formato binario `.evt`.

### 4. Limitación empírica declarada sobre `SecEvent.Evt`
En `hacking-case.dd`, `WINDOWS/system32/config/SecEvent.Evt` (inodo `3677`) contiene únicamente 37 bytes no nulos, una sola firma `LfLe` y `0` registros tanto en `evtinfo` como en `evtexport`. En consecuencia, el escenario «Actividad de cuentas» de la sección 2.2 de la memoria no puede sostenerse empíricamente con esta imagen y queda declarado como limitación de los datos de origen.

### 5. Variante experimental `B-sin-abstencion`
Se añade `agent/prompts/system_es_sin_abstencion.md` (idéntico a `system_es.md` salvo la eliminación de la regla 5 de abstención explícita y la renumeración 6→5, 7→6) y la condición `--condition B-sin-abstencion` en `scripts/agent.py`, registrando `prompt_file` y `prompt_sha256` en todas las trazas de sesión.

## Consecuencias

- **Positivas:** se completan las seis herramientas del servidor MCP (cubriendo OE2, RF4 y RF5) con evidencia automatizada de resistencia a inyección de comandos; se eliminan las dos fuentes empíricas de error de invocación del modelo 3B sin añadir guardas heurísticas; `docs/schema-exposed.json` fija de forma auditable el contrato expuesto en `v0.6.0`.
- **Negativas / Compromisos:** los cambios en `list_tools()` rompen deliberadamente la comparabilidad directa con las trazas piloto previas a `v0.6.0`, por lo que toda la campaña experimental definitiva se ejecuta a partir de la etiqueta `v0.6.0`. Se incorpora `libevt-utils` (`20200926-1.1build1`) como dependencia de sistema documentada en `pyproject.toml`.
