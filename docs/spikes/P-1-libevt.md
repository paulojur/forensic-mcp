# Spike P-1: Evaluación de `libevt` para ficheros `.evt` legados

- **Fecha:** 2026-12-04
- **Estado:** Superado (opción 2: paquete del sistema `libevt-utils`)
- **Alcance:** Solo decisión e inspección de interfaz real; sin implementación de código.

## 1. Contexto

Los registros de eventos de la imagen NIST CFReDS Hacking Case (`hacking-case.dd`, partición NTFS en offset 63) utilizan el formato binario legado `.evt` (Windows XP, firma `LfLe`), no `.evtx`:

- `WINDOWS/system32/config/SysEvent.Evt` (inodo `3678`)
- `WINDOWS/system32/config/AppEvent.Evt` (inodo `3676`)
- `WINDOWS/system32/config/SecEvent.Evt` (inodo `3677`)

`python-evtx` no es aplicable a `.evt`. Se evaluaron las opciones en el orden fijado en el encargo.

## 2. Opciones evaluadas

1. **`pip install libevt-python` (descartada):** El *wheel* disponible (`libevt_python-20260705-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl`) únicamente empaqueta el módulo nativo `pyevt.cpython-312-x86_64-linux-gnu.so` y `_build.py`. No incluye el binario `evtinfo` ni `evtexport`. No se instaló en `.venv`.
2. **Paquete del sistema `libevt-utils` (adoptada):** Disponible en Ubuntu Noble (`universe`) en la versión `20200926-1.1build1`. Instala `/usr/bin/evtinfo` y `/usr/bin/evtexport` (ambos `20200926`).
3. **Compilación de `libyal`:** No necesaria al funcionar la opción 2.

## 3. Interfaz real verificada (`--help`)

### `evtinfo`

```text
Usage: evtinfo [ -c codepage ] [ -hvV ] source
```

Opciones relevantes: `-c` (por defecto `windows-1252`), `-h`, `-v`, `-V`. El argumento posicional `source` es un fichero `.evt` extraído en disco.

### `evtexport`

```text
Usage: evtexport [ -c codepage ] [ -l log_file ] [ -m mode ]
                 [ -p resource_files_path ] [ -r registy_files_path ]
                 [ -s system_file ] [ -S software_file ]
                 [ -t event_log_type ] [ -hvV ] source
```

Opciones relevantes: `-m` (`all`, `items` [por defecto], `recovered`), `-c` (por defecto `windows-1252`), `-h`, `-v`, `-V`.

## 4. Resultados empíricos sobre `hacking-case.dd`

Extracción temporal en `/tmp/evtspike` mediante `icat -o 63` (fuera de la raíz de evidencias, eliminada tras la prueba):

| Artefacto | Inodo | `evtinfo` (`Number of records` / `recovered`) | `evtexport -m items` (registros exportados) | `Log type` |
| --- | --- | --- | --- | --- |
| `SysEvent.Evt` | `3678` | `141` / `0` | `141` | `System` |
| `AppEvent.Evt` | `3676` | `41` / `0` | `41` | `Application` |
| `SecEvent.Evt` | `3677` | `0` / `0` | `0` (`No records to export.`) | `Security` |

Formato observado por registro en `evtexport -m items`:
- Cabecera inicial: `evtexport 20200926` seguida de línea en blanco.
- Cada registro comienza en `Event number\t\t\t: <N>` y se separa del siguiente por línea en blanco.
- Campos observados: `Event number`, `Creation time` (`MMM DD, YYYY HH:MM:SS UTC`), `Written time`, `Event type`, `User security identifier` (opcional), `Computer name`, `Source name`, `Event category`, `Event identifier`, `Number of strings`, `String: <k>` (puede contener saltos de línea embebidos en el texto de la cadena).

## 5. Decisión y limitación declarada

- **Decisión:** Se adopta `libevt-utils` (`20200926-1.1build1`) como dependencia de sistema nueva (R5), que se declarará en `pyproject.toml` en P0 y en la auditoría de sesión. Se habilitan las entradas de catálogo `evt_info` (`evtinfo`) y `evt_export` (`evtexport -m items`) en P0 y el *backend* `evt` de `parse_activity_log` en P2 nivel 2.
- **Limitación de datos (`SecEvent.Evt`):** `SecEvent.Evt` (inodo `3677`) contiene únicamente 37 bytes no nulos con una sola firma `LfLe` y 0 registros exportables (`Number of records: 0`). El escenario «Actividad de cuentas» de la sección 2.2 de la memoria no puede sostenerse con esta imagen y queda declarado como limitación empírica de la fuente de datos, no como limitación técnica del servidor.
