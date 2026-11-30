# Contrato de Datos de la Interfaz Web de Revisión Forense (v0.4.0)

Este documento especifica formalmente los esquemas de intercambio de datos, los contratos de API y las estructuras consumidas y emitidas por el panel de revisión pericial (`web/`). Permite la implementación y auditoría de la interfaz de forma completamente desacoplada del código fuente del servidor MCP.

---

## 1. Esquema del Fichero de Hallazgos (`findings.json`)

El panel estático consume los hallazgos periciales a través de una petición HTTP `GET` al recurso `/findings.json` (o alternativamente a la ruta especificada mediante el parámetro de consulta `?datos=<ruta_relativa>`).

### 1.1 Estructura Raíz del Documento

```json
{
  "case_id": "string",
  "source_id": "string",
  "exported_at_utc": "string (ISO 8601 UTC: YYYY-MM-DDTHH:MM:SSZ)",
  "total_findings": "integer",
  "complete_provenance_count": "integer",
  "findings": [
    {
      "id": "string (identificador estable, ej. finding-001)",
      "title": "string (título descriptivo en castellano)",
      "tool": "string (hash_evidence_file | get_file_metadata | list_directory | build_timeline)",
      "presented_at_utc": "string (ISO 8601 UTC)",
      "body": { ... },
      "provenance": { ... },
      "is_provenance_complete": "boolean"
    }
  ]
}
```

### 1.2 Bloque Universal de Proveniencia (`provenance`)

Conforme a la sección 2.6 de la memoria y la ADR-003, toda respuesta pericial contiene **estrictamente seis campos obligatorios**. La ausencia o vacuidad de cualquiera de ellos invalida la completitud probatoria del hallazgo:

| Campo | Tipo | Restricción / Formato | Semántica |
| :--- | :--- | :--- | :--- |
| `case_id` | `string` | No vacío | Identificador unívoco del caso pericial (ej. `CFREDS-HACKING-2004`). |
| `source_id` | `string` | No vacío | Identificador del soporte o fuente de evidencia física/lógica (ej. `SCHARDT-001`). |
| `hash` | `string` | `^sha256:[0-9a-f]{64}$` | Hash SHA-256 de la imagen de origen como artefacto de procedencia, siempre con prefijo `sha256:`. |
| `inodo_ruta` | `string` | No vacío | Localizador canónico forense (`offset:<sector>:inode:<num>[:nombre]`, `offset:<sector>:root:paged[...]` o ruta resuelta). |
| `timestamp_utc` | `string` | ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) | Instante temporal en que se ejecutó el análisis pericial. |
| `rpc_call_id` | `string` | `^call-[0-9a-f-]+$` o UUID | Identificador de llamada RPC correlacionable 1:1 con el registro de auditoría (`audit.jsonl`). |

---

## 2. Esquemas Específicos por Herramienta (`body`)

El objeto `body` varía de acuerdo con la herramienta forense que produjo la afirmación pericial:

### 2.1 Herramienta `hash_evidence_file` (RF1)

Cálculo de integridad criptográfica y cotejo de evidencia:

```json
{
  "md5": "aee4fcd9301c03b3b054623ca261959a",
  "sha256": "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312",
  "size_bytes": 4871301120,
  "verified": true,
  "official_reference_md5": "aee4fcd9301c03b3b054623ca261959a",
  "matches_official_reference": true
}
```

- `verified`: `true` si coincide con el hash suministrado en la llamada, `false` si discrepa, o `null` si no se aportó valor previo.
- `matches_official_reference`: booleano de cotejo explícito frente al patrón forense oficial NIST/CFREDS.

### 2.2 Herramienta `get_file_metadata` (RF2)

Metadatos extraídos directamente de la tabla de archivos maestros (MFT/inodo):

```json
{
  "metadata": {
    "entry_number": 128,
    "sequence_number": 1,
    "names": ["DETLOG.TXT"],
    "allocated": true,
    "actual_size_bytes": 70936,
    "allocated_size_bytes": 73728,
    "file_type": "regular",
    "parent_inode": 5,
    "parent_sequence": 5,
    "mtime_utc": "2004-08-19T13:41:00Z",
    "atime_utc": "2004-08-20T10:15:00Z",
    "ctime_utc": "2004-08-19T13:41:00Z",
    "crtime_utc": "2004-08-19T13:40:00Z"
  }
}
```

### 2.3 Herramienta `list_directory` (RF2)

Listado paginado de entradas de directorio:

```json
{
  "total_entries": 42,
  "offset": 0,
  "limit": 15,
  "has_more": true,
  "entries": [
    {
      "inode": "128",
      "name": "DETLOG.TXT",
      "entry_type": "r/r",
      "size_bytes": 70936,
      "is_allocated": true
    }
  ]
}
```

### 2.4 Herramienta `build_timeline` (RF3)

Eventos cronológicos ordenados de forma determinista con paginación en flujo. A partir de v0.5.0 incluye además `provenance` y `rpc_call_id` en la raíz del resultado (ambos opcionales por retrocompatibilidad y siempre rellenados por el servidor incluso cuando `events` está vacío, para garantizar trazabilidad de pruebas negativas):

```json
{
  "total_matching": 156,
  "offset": 0,
  "limit": 20,
  "has_more": true,
  "next_offset": 20,
  "provenance": {
    "case_id": "CFREDS-HACKING-2004",
    "source_id": "SCHARDT-001",
    "hash": "sha256:65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312",
    "inodo_ruta": "offset:63:timeline:paged[0:20]",
    "timestamp_utc": "2026-11-30T18:00:00Z",
    "rpc_call_id": "..."
  },
  "rpc_call_id": "...",
  "events": [
    {
      "timestamp_utc": "2004-08-19T13:41:00Z",
      "tag": "mtime",
      "file_path": "/Documents and Settings/Mr. Evil/Desktop/trojan.exe",
      "inode": "1172",
      "size_bytes": 45056,
      "is_allocated": true,
      "provenance": { ... }
    }
  ]
}
```

---

## 3. Contrato de la API de Decisiones (`/api/decisions`)

El backend local (`ui_server.py`) expone los siguientes endpoints HTTP sobre `http://127.0.0.1:<PORT>`.

### 3.1 Consulta de Decisiones Registradas (`GET /api/decisions`)

Recupera la lista ordenada de decisiones registradas en `decisions.jsonl`.

- **Petición:** `GET /api/decisions`
- **Cabeceras:** Ninguna requerida.
- **Respuesta:** `200 OK`, `Content-Type: application/json; charset=utf-8`

```json
[
  {
    "index": 1,
    "decision_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "finding_id": "finding-001",
    "decision": "confirmado",
    "timestamp_utc": "2026-11-13T16:15:30Z",
    "analyst_note": "Hash MD5 coincide plenamente con la referencia oficial de NIST CFREDS.",
    "prev_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "record_sha256": "4a7d...b38e"
  }
]
```

Si el fichero `decisions.jsonl` no existe aún, devuelve array vacío `[]` con código `200 OK`.

### 3.2 Registro de una Decisión (`POST /api/decisions`)

Añade una decisión a la cadena persistente inmutable.

- **Petición:** `POST /api/decisions`
- **Cabeceras requeridas:**
  - `Content-Type: application/json` (estricto; cualquier otro valor rechaza con `415 Unsupported Media Type`).
  - `Origin` (si está presente): debe coincidir exactamente con `http://127.0.0.1:<PORT>` o `http://localhost:<PORT>` (rechaza con `403 Forbidden`).
  - `Host`: debe coincidir con `127.0.0.1:<PORT>` o `localhost:<PORT>` (rechaza con `403 Forbidden`).
- **Límite de cuerpo:** Máximo 8192 bytes (8 KB). Cuerpos mayores devuelven `413 Payload Too Large`.
- **Cuerpo JSON aceptado:**

```json
{
  "finding_id": "finding-001",
  "decision": "confirmado",
  "analyst_note": "Nota explicativa pericial opcional (máx. 500 caracteres)."
}
```

- **Restricciones de validación Pydantic:**
  - `finding_id`: `string`, no vacío.
  - `decision`: estrictamente `"confirmado"` o `"descartado"`.
  - `analyst_note`: `string`, opcional, longitud máxima de 500 caracteres (por defecto cadena vacía `""`).
  - Campos adicionales no permitidos (`extra="forbid"`). Si se envían claves no reconocidas, devuelve `400 Bad Request`.
- **Respuesta satisfactoria:** `201 Created`, con el registro serializado generado e insertado en la cadena de hashes.

### 3.3 Estructura de la Cadena de Hashes (`decisions.jsonl`)

Cada línea del fichero `decisions.jsonl` es un objeto JSON canónico que contiene exactamente:

1. `index`: entero secuencial continuo empezando en 1 (`1, 2, 3, ...`).
2. `decision_id`: identificador UUIDv4 (`string`).
3. `finding_id`: identificador del hallazgo (`string`).
4. `decision`: `"confirmado"` o `"descartado"`.
5. `timestamp_utc`: marca temporal ISO 8601 UTC del momento de registro.
6. `analyst_note`: nota pericial (`string`).
7. `prev_sha256`: SHA-256 hexadecimal de 64 caracteres. Para el registro `index == 1`, es exactamente `0000000000000000000000000000000000000000000000000000000000000000` (64 ceros). Para `index > 1`, coincide exactamente con el `record_sha256` del registro anterior.
8. `record_sha256`: SHA-256 hexadecimal del JSON canónico del registro excluyendo la clave `record_sha256`.

**Definición de JSON canónico:**
```python
canonical_bytes = json.dumps(
    record_without_hash,
    sort_keys=True,
    separators=(',', ':'),
    ensure_ascii=False,
).encode("utf-8")
record_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
```

---

## 4. Contrato de la Zona de Conversación (Integración Futura del Agente IA)

En la entrega actual (v0.4.0), la columna izquierda del panel web muestra la estructura visual de conversación pero permanece **visualmente desactivada** con la advertencia `"Integración del agente de IA pendiente. Canal no activo"`.

Para habilitar la futura integración de la capa agéntica (v0.5.0 / RF4-RF5) sin requerir rediseño de interfaz, se define el contrato de intercambio de mensajes:

```json
{
  "conversation_id": "string (UUID)",
  "session_status": "inactive | active | finished",
  "turns": [
    {
      "turn_id": "integer",
      "role": "user | assistant | tool",
      "timestamp_utc": "string (ISO 8601 UTC)",
      "content": "string (contenido del mensaje en texto plano o markdown)",
      "tool_calls": [
        {
          "tool_name": "string",
          "arguments": { ... },
          "rpc_call_id": "string",
          "status": "ok | error"
        }
      ]
    }
  ]
}
```

---

## 5. Matriz de Errores y Códigos HTTP del Servidor de Interfaz

| Código HTTP | Causa | Formato del Cuerpo de Error |
| :--- | :--- | :--- |
| `400 Bad Request` | Payload malformado o violación de reglas Pydantic | `{"error": "BAD_REQUEST", "message": "Detalle del campo inválido"}` |
| `403 Forbidden` | Cabecera `Origin` o `Host` no local, o intento de path traversal en estáticos | `{"error": "FORBIDDEN", "message": "Access restricted to loopback origin"}` |
| `404 Not Found` | Fichero estático inexistente dentro de `web/` | `{"error": "NOT_FOUND", "message": "Resource not found"}` |
| `413 Payload Too Large` | Cuerpo POST superior a 8192 bytes | `{"error": "PAYLOAD_TOO_LARGE", "message": "Payload exceeds 8 KB limit"}` |
| `415 Unsupported Media Type` | Cabecera `Content-Type` distinta de `application/json` | `{"error": "UNSUPPORTED_MEDIA_TYPE", "message": "Content-Type must be application/json"}` |
| `500 Internal Error` | Intento de ubicar `decisions.jsonl` dentro de la raíz de evidencia o fallo de E/S | `{"error": "STORAGE_VIOLATION", "message": "Decisions log cannot reside inside evidence root"}` |

