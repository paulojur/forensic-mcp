# ADR-006: Servidor backend local mínimo, interfaz pericial estática desconectada y cadena criptográfica de dictámenes

- **Estado:** Aceptada
- **Fecha:** 2026-11-13

## Contexto

El Hito v0.4.0 del proyecto implementa el panel de revisión pericial para la visualización, inspección y dictamen de los hallazgos extraídos de la evidencia (`web/`). En entornos periciales forenses y judiciales, los paneles de análisis afrontan tres riesgos críticos:
1. **Exfiltración o contaminación por red:** La introducción de dependencias externas (CDNs, gestores de paquetes npm, frameworks pesados de frontend) abre vectores de ataque y fugas de datos hacia internet durante la visualización de evidencias sensibles.
2. **Superficie de ataque y complejidad de cadena de suministro:** El uso de frameworks web completos (FastAPI, Flask, Starlette, uvicorn) añade decenas de dependencias transitivas ajenas a la misión forense.
3. **Repudiabilidad de las decisiones del perito:** Las notas y confirmaciones de hallazgos suelen quedar relegadas a `localStorage` volátil del navegador o a bases de datos mutables sin garantías criptográficas de inmutabilidad.

## Decisiones

### 1. Interfaz puramente estática sin dependencias ni compilación
La interfaz web reside en `web/` (`index.html`, `styles.css`, `app.js`) y se implementa exclusivamente en Vanilla HTML5/CSS/JavaScript sin herramientas de empaquetado (webpack, vite), sin transpiladores y con prohibición absoluta de llamadas a dominios externos o CDNs (verificado mediante la prueba automatizada `tests/test_frontend_offline.py`).

El diseño adopta una sobriedad editorial pericial estricta: paleta reducida a 7 tonos sin gradientes, tipografía del sistema, bordes con radio máximo de 2px, y ausencia de elementos decorativos o animaciones superfluas.

### 2. Backend local exclusivo sobre biblioteca estándar y Pydantic
El servidor web local (`src/forensic_mcp/ui_server.py`) se implementa sobre `http.server.ThreadingHTTPServer` de la biblioteca estándar de Python, incorporando únicamente `pydantic` (ya presente en el proyecto) para la validación estricta de esquemas:
- **Enlace estricto a bucle local (loopback):** El servidor escucha exclusivamente en `127.0.0.1`. Se prohíbe explícitamente y se aborta el arranque ante cualquier intento de enlace a `0.0.0.0` o interfaces de red externas.
- **Defensa en profundidad en el endpoint de decisiones (`POST /api/decisions`):**
  - Rechazo con `415 Unsupported Media Type` ante cualquier cabecera `Content-Type` distinta de `application/json` (bloqueando CSRF basados en envíos simples de formularios multipart o urlencoded desde navegadores).
  - Verificación estricta de las cabeceras `Origin` y `Host`, restringiéndolas a `127.0.0.1` o `localhost`.
  - Límite duro de tamaño de cuerpo de 8 KB (8192 bytes), devolviendo `413 Payload Too Large`.
  - Validación Pydantic con `extra="forbid"` y longitudes acotadas.

### 3. Separación arquitectural entre `findings.json` y `audit.jsonl`
El fichero `audit.jsonl` es la bitácora operativa de bajo nivel del servidor MCP (*append-only* por proceso pericial). Por el contrario, `web/findings.json` es un artefacto consolidado de triaje generado de forma determinista mediante `scripts/export_findings.py`.
Mantenerlos desacoplados evita que el frontend deba procesar o exponer toda la telemetria interna del servidor, mientras que el campo `rpc_call_id` presente en el bloque `Provenance` permite la correlación cruzada 1:1 indiscutible entre la pantalla de revisión y la auditoría pericial subyacente.

### 4. Cadena de hashes inmutable para el registro de dictámenes (`decisions.jsonl`)
Las confirmaciones o descartes de hallazgos efectuados por el analista se persisten directamente en disco mediante escrituras *append-only* en `decisions.jsonl` (protegidas por cerrojo de concurrencia `threading.RLock`). Cada registro incorpora un enlace criptográfico determinista:
- Registro génesis (`index == 1`): `prev_sha256 = "0" * 64`.
- Registros sucesivos (`index > 1`): `prev_sha256` idéntico al `record_sha256` del registro inmediatamente anterior.
- `record_sha256`: SHA-256 sobre la representación canónica en JSON (claves ordenadas, sin espacios decorativos, UTF-8) excluyendo la propia clave de hash.
Cualquier manipulación manual posterior en disco de notas, estados o índices rompe la cadena y es acusada de inmediato por el script verificador `scripts/verify_decisions_chain.py`.

### 5. Prohibición de escritura dentro de la raíz de evidencia
En consonancia con el contrato de seguridad de la evidencia, `ui_server.py` valida antes de cualquier escritura que la ruta de destino de `decisions.jsonl` no se encuentre situada dentro de `FORENSIC_MCP_EVIDENCE_ROOT`, denegando la operación con error interno si se intentase violar este aislamiento.

### 6. Desactivación controlada de la zona de conversación
La columna izquierda del panel web muestra la estructura de interacción técnica pero permanece visiblemente desactivada en esta entrega. Esto previene la simulación engañosa de respuestas sintéticas y establece con transparencia que la integración del agente de IA autónomo corresponde a la siguiente fase de desarrollo (v0.5.0 / RF4-RF5).

### 7. Nota sobre la evolución hacia producción
Se declara explícitamente que en un despliegue de producción integrado, la acción de confirmar o descartar un hallazgo constituiría una herramienta pericial propia (`record_analyst_decision`) invocada sobre el servidor MCP, quedando registrada dentro del flujo central de `audit.jsonl`. En la entrega actual (v0.4.0), mantenerlo en un backend HTTP desacoplado con cadena de hashes propia permite verificar la interfaz y la inmutabilidad de dictámenes sin alterar la superficie de herramientas ya estabilizadas en v0.3.1.

### 8. Reconciliación con el RNF1 (aislamiento de red)

El backend de interfaz abre un socket TCP en bucle local durante la sesión de
revisión. Esto no constituye una excepción al RNF1, que exige la ausencia de
red externa durante el análisis, por tres razones concurrentes.

El enlace se restringe a 127.0.0.1, de modo que ningún paquete abandona la pila
local ni alcanza una interfaz de red física. El socket existe únicamente
mientras el perito mantiene abierta la sesión de revisión, y se cierra antes de
cualquier ejecución del protocolo experimental: la fase de análisis medida en el
capítulo 4 se ejecuta sin interfaz. Y el servidor MCP no abre sockets en ningún
momento, mantiene el transporte stdio, y la prueba
test_mcp_tool_audit_log_and_no_sockets sigue verificándolo en la suite.

El control de exfiltración del contrato de seguridad de evidencias (sección 2.3)
recae sobre el servidor MCP, que es quien lee la evidencia. El backend de
interfaz nunca abre artefactos de la imagen: solo sirve ficheros estáticos y
escribe el registro de dictámenes.

### 9. Micro-copy en lugar de tour guiado
El panel lo usa un único analista, de forma repetida, que aprende la interfaz una sola vez; además, la banca lo lee en capturas dentro de la memoria, no en ejecución. Un tour guiado se descarta porque resuelve un problema que existe una única vez, exige estado persistido para saber que ya fue visto (contrario al principio de no persistir estado en el navegador) y es el patrón visual más reconocible de un producto genérico. La solución adoptada es nombrar en lugar de explicar: una línea de apoyo bajo cada zona, estados vacíos con instrucción y una guía de lectura de la procedencia en `<details>` nativo, sin JavaScript. La prueba `tests/test_frontend_offline.py` impide que se introduzcan `localStorage`, `sessionStorage` o `indexedDB`. Limitación asumida: la guía colapsada no aparece en capturas; para la memoria se captura con la guía abierta.

Coherencia del código de color: en este panel el color de alerta significa únicamente procedencia incompleta. El banner de error de datos (fichero ausente o mal formado) usa por ello tinta, con la etiqueta «ERROR DE DATOS» y un borde izquierdo de 1 px; atribuir un segundo significado al alerta vaciaría el código de color.

### 10. La evidencia es dato, nunca marcado
La evidencia es la fuente de datos más hostil del sistema: un nombre de fichero puede contener marcado HTML o JavaScript (`<img src=x onerror=alert(1)>` es un nombre válido en NTFS). Una interfaz que lo interpretase como marcado ejecutaría código elegido por el autor de la evidencia dentro del panel del analista. Auditoría de `web/app.js`: los campos de evidencia (`file_path`, nombres de fichero, `inodo_ruta`, `inode`) ya pasaban por `escapeHtml`; no se encontró una vulnerabilidad explotable. Sí se encontraron valores de `findings.json` interpolados sin escapar (`total_entries`, `offset`, `limit`, `total_matching` y el índice de decisión), que hoy son números generados por el servidor pero no están garantizados; ahora también se escapan. `escapeHtml` pasó a tratar de forma uniforme cualquier valor no nulo (antes descartaba valores falsos como `0`). Se añade `tests/test_frontend_rendering.py`, que (1) comprueba que la cadena de reemplazos de `escapeHtml` convierte el payload en texto, (2) analiza `app.js` y falla ante cualquier interpolación en una plantilla con marcado que no sea `escapeHtml(...)` ni esté en una lista cerrada de formas sin evidencia, y (3) prohíbe otros sumideros (`outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`). Limitación asumida: no hay motor de JavaScript en el entorno de pruebas, por lo que el contrato se verifica de forma estática y no renderizando el DOM; la defensa de `escapeHtml` se mantiene como una sola función central, no repartida por el código.

## Consecuencias

- **Positivas:** Seguridad absoluta contra exfiltración en el navegador; trazabilidad criptográfica de las decisiones del perito independiente del almacenamiento volátil del navegador; cero dependencias añadidas a `pyproject.toml`; verificación automatizada de cadena rota.
- **Negativas / Limitaciones:** `ThreadingHTTPServer` de la biblioteca estándar carece de optimizaciones avanzadas para concurrencias masivas, lo cual resulta plenamente aceptable para su uso exclusivo en una sesión local de un único perito (`127.0.0.1`).




