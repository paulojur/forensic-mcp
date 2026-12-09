/**
 * Panel de Revisión Forense (v0.4.0)
 * Cliente web estático sin dependencias externas ni frameworks.
 */

(function () {
  "use strict";

  const REQUIRED_PROVENANCE_FIELDS = [
    "case_id",
    "source_id",
    "hash",
    "inodo_ruta",
    "timestamp_utc",
    "rpc_call_id",
  ];

  let currentFindingsData = null;
  let activeFindingId = null;
  let decisionsMap = new Map(); // finding_id -> record

  // Elementos DOM
  const totalCountEl = document.getElementById("total-count");
  const completeCountEl = document.getElementById("complete-count");
  const alertCountEl = document.getElementById("alert-count");
  const caseSourceEl = document.getElementById("case-source-indicator");
  const listContainerEl = document.getElementById("findings-list-container");
  const detailContainerEl = document.getElementById("detail-container");
  const filterSearchEl = document.getElementById("filter-search");
  const filterToolEl = document.getElementById("filter-tool");
  const errorBannerEl = document.getElementById("global-error-banner");

  function showError(msg) {
    if (!errorBannerEl) return;
    errorBannerEl.textContent = "";
    const label = document.createElement("span");
    label.className = "error-banner-label";
    label.textContent = "ERROR DE DATOS";
    const text = document.createElement("span");
    text.textContent = msg;
    errorBannerEl.appendChild(label);
    errorBannerEl.appendChild(text);
    errorBannerEl.style.display = "block";
  }

  function hideError() {
    if (!errorBannerEl) return;
    errorBannerEl.style.display = "none";
  }

  function isProvenanceComplete(prov) {
    if (!prov || typeof prov !== "object") return false;
    for (const key of REQUIRED_PROVENANCE_FIELDS) {
      const val = prov[key];
      if (val === undefined || val === null || String(val).trim() === "") {
        return false;
      }
    }
    return true;
  }

  function getQueryParam(name) {
    const params = new URLSearchParams(window.location.search);
    return params.get(name);
  }

  async function loadDecisions() {
    try {
      const resp = await fetch("/api/decisions");
      if (resp.ok) {
        const records = await resp.json();
        decisionsMap.clear();
        for (const r of records) {
          decisionsMap.set(r.finding_id, r);
        }
      }
    } catch {
      // Backend opcional o en ejecución como estático puro
      console.warn("Backend /api/decisions no disponible. Funcionando en modo solo lectura.");
    }
  }

  async function submitDecision(findingId, decisionType, note) {
    const statusLine = document.getElementById("decision-status-line");
    if (statusLine) {
      statusLine.textContent = "Registrando decisión en la cadena criptográfica...";
      statusLine.style.color = "var(--color-tinta-secundaria)";
    }

    try {
      const resp = await fetch("/api/decisions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          finding_id: findingId,
          decision: decisionType,
          analyst_note: note || "",
        }),
      });

      if (!resp.ok) {
        const errPayload = await resp.json().catch(() => ({}));
        const errMsg = errPayload.message || `Error del servidor (${resp.status})`;
        if (statusLine) {
          statusLine.textContent = `Error al registrar: ${errMsg}`;
          statusLine.style.color = "var(--color-alerta)";
        }
        return;
      }

      const savedRecord = await resp.json();
      decisionsMap.set(findingId, savedRecord);
      renderFindingsList();
      renderDetail(findingId);
    } catch (err) {
      if (statusLine) {
        statusLine.textContent = `Error de red: no se pudo contactar con el backend local (${err.message})`;
        statusLine.style.color = "var(--color-alerta)";
      }
    }
  }

  async function init() {
    hideError();
    await loadDecisions();

    const dataFile = getQueryParam("datos") || "findings.json";

    try {
      const resp = await fetch(dataFile);
      if (!resp.ok) {
        throw new Error(
          `No hay datos de hallazgos: no se pudo leer '${dataFile}' (HTTP ${resp.status}). ` +
          "Genérelos con: source .venv/bin/activate && python scripts/export_findings.py --image <ruta_a_hacking-case.dd>"
        );
      }
      currentFindingsData = await resp.json();
    } catch (err) {
      showError(err.message);
      listContainerEl.innerHTML = '<div class="empty-selection">Aún no hay hallazgos que listar. Genere web/findings.json con: source .venv/bin/activate &amp;&amp; python scripts/export_findings.py --image &lt;ruta_a_hacking-case.dd&gt;</div>';
      return;
    }

    if (!currentFindingsData || !Array.isArray(currentFindingsData.findings)) {
      showError("El fichero de hallazgos tiene un formato no válido: falta la lista 'findings'. Vuelva a generarlo con scripts/export_findings.py.");
      listContainerEl.innerHTML = '<div class="empty-selection">El fichero de hallazgos no se pudo interpretar. Vuelva a generarlo con scripts/export_findings.py.</div>';
      return;
    }

    // Calcular métricas
    const findings = currentFindingsData.findings;
    let completeCount = 0;
    for (const f of findings) {
      if (isProvenanceComplete(f.provenance)) {
        completeCount++;
      }
    }
    const alertCount = findings.length - completeCount;

    totalCountEl.textContent = findings.length;
    completeCountEl.textContent = completeCount;
    alertCountEl.textContent = alertCount;
    if (alertCount > 0) {
      alertCountEl.classList.add("metric-alert");
    }

    const caseId = currentFindingsData.case_id || "SIN-CASO";
    const srcId = currentFindingsData.source_id || "SIN-FUENTE";
    caseSourceEl.textContent = `${caseId} / ${srcId}`;

    // Event listeners para filtros
    filterSearchEl.addEventListener("input", renderFindingsList);
    filterToolEl.addEventListener("change", renderFindingsList);

    renderFindingsList();

    // Seleccionar primer hallazgo por defecto
    if (findings.length > 0) {
      selectFinding(findings[0].id);
    }
  }

  function renderFindingsList() {
    if (!currentFindingsData) return;

    const searchTerm = (filterSearchEl.value || "").toLowerCase().trim();
    const toolFilter = filterToolEl.value || "";

    const filtered = currentFindingsData.findings.filter((f) => {
      const matchSearch = !searchTerm || f.title.toLowerCase().includes(searchTerm) || f.id.toLowerCase().includes(searchTerm);
      const matchTool = !toolFilter || f.tool === toolFilter;
      return matchSearch && matchTool;
    });

    listContainerEl.innerHTML = "";

    if (filtered.length === 0) {
      listContainerEl.innerHTML = '<div class="empty-selection">Ningún hallazgo coincide con la búsqueda o el filtro. Vacíe el cuadro de búsqueda o elija "Todas las herramientas".</div>';
      return;
    }

    for (const f of filtered) {
      const itemEl = document.createElement("div");
      itemEl.className = "finding-item";
      if (f.id === activeFindingId) {
        itemEl.classList.add("selected");
      }

      const complete = isProvenanceComplete(f.provenance);
      const decision = decisionsMap.get(f.id);

      let decisionBadge = "";
      if (decision) {
        if (decision.decision === "confirmado") {
          decisionBadge = '<span class="badge-tag badge-confirmed">CONFIRMADO</span>';
        } else if (decision.decision === "descartado") {
          decisionBadge = '<span class="badge-tag badge-discarded">DESCARTADO</span>';
        }
      }

      const alertBadge = !complete
        ? '<span class="badge-tag badge-alert">PROCEDENCIA INCOMPLETA</span>'
        : "";

      itemEl.innerHTML = `
        <div class="finding-meta">
          <span class="finding-tool">${escapeHtml(f.tool)}</span>
          <span class="finding-time">${escapeHtml(f.presented_at_utc || "")}</span>
        </div>
        <div class="finding-title">${escapeHtml(f.title)}</div>
        <div class="finding-badges">
          <span class="badge-tag">${escapeHtml(f.id)}</span>
          ${decisionBadge}
          ${alertBadge}
        </div>
      `;

      itemEl.addEventListener("click", () => selectFinding(f.id));
      listContainerEl.appendChild(itemEl);
    }
  }

  function selectFinding(id) {
    activeFindingId = id;

    // Actualizar clase selected en la lista
    const items = listContainerEl.querySelectorAll(".finding-item");
    const findings = currentFindingsData ? currentFindingsData.findings : [];
    const targetIndex = findings.findIndex((f) => f.id === id);

    renderFindingsList();
    renderDetail(id);
  }

  function renderDetail(id) {
    const finding = currentFindingsData.findings.find((f) => f.id === id);
    if (!finding) {
      detailContainerEl.innerHTML = '<div class="empty-selection">El hallazgo solicitado no existe en los datos cargados. Seleccione otro hallazgo de la lista.</div>';
      return;
    }

    const decision = decisionsMap.get(id);
    const isConfirmed = decision && decision.decision === "confirmado";
    const isDiscarded = decision && decision.decision === "descartado";

    let bodyHtml = "";
    if (finding.tool === "hash_evidence_file") {
      bodyHtml = renderHashBody(finding.body);
    } else if (finding.tool === "get_file_metadata") {
      bodyHtml = renderMetadataBody(finding.body);
    } else if (finding.tool === "list_directory") {
      bodyHtml = renderListDirectoryBody(finding.body);
    } else if (finding.tool === "build_timeline") {
      bodyHtml = renderTimelineBody(finding.body);
    } else {
      bodyHtml = `<pre class="mono-cell">${escapeHtml(JSON.stringify(finding.body, null, 2))}</pre>`;
    }

    const provHtml = renderProvenanceCard(finding.provenance);

    detailContainerEl.innerHTML = `
      <div class="detail-header">
        <h2 class="detail-title">${escapeHtml(finding.title)}</h2>
        <div class="detail-meta-row">
          <span>ID: <strong>${escapeHtml(finding.id)}</strong></span>
          <span>HERRAMIENTA: <strong>${escapeHtml(finding.tool)}</strong></span>
          <span>PRESENTADO: <strong>${escapeHtml(finding.presented_at_utc || "--")}</strong></span>
        </div>
      </div>

      <div class="decision-bar">
        <div class="decision-bar-title">Dictamen del Analista Forense</div>
        <div class="decision-actions">
          <button class="btn btn-confirm ${isConfirmed ? 'btn-active-confirm' : ''}" id="btn-decision-confirm">
            Confirmar Hallazgo
          </button>
          <button class="btn btn-discard ${isDiscarded ? 'btn-active-discard' : ''}" id="btn-decision-discard">
            Descartar
          </button>
          <input type="text" id="analyst-note-field" class="analyst-note-input"
            maxlength="500" placeholder="Nota de dictamen pericial (opcional, máx. 500 caract.)..."
            value="${decision ? escapeHtml(decision.analyst_note || "") : ""}">
        </div>
        <div class="decision-status-line" id="decision-status-line">
          ${decision ? `Registrado en cadena (Índice ${escapeHtml(decision.index)}) | Hash: ${escapeHtml(decision.record_sha256)}` : 'Pendiente de dictamen.'}
        </div>
      </div>

      <div class="detail-section">
        <div class="section-label">Resultado Forense Normalizado</div>
        ${bodyHtml}
      </div>

      <div class="detail-section">
        <div class="section-label">Trazabilidad y Procedencia Probatoria (6 campos obligatorios)</div>
        ${provHtml}
      </div>
    `;

    // Event listeners para botones de decisión
    const btnConfirm = document.getElementById("btn-decision-confirm");
    const btnDiscard = document.getElementById("btn-decision-discard");
    const noteField = document.getElementById("analyst-note-field");

    if (btnConfirm) {
      btnConfirm.addEventListener("click", () => {
        submitDecision(finding.id, "confirmado", noteField.value);
      });
    }

    if (btnDiscard) {
      btnDiscard.addEventListener("click", () => {
        submitDecision(finding.id, "descartado", noteField.value);
      });
    }

    // Botón de copia de hash
    const btnCopy = document.getElementById("btn-copy-hash");
    if (btnCopy) {
      btnCopy.addEventListener("click", () => {
        const hashVal = btnCopy.getAttribute("data-hash") || "";
        navigator.clipboard.writeText(hashVal).then(() => {
          btnCopy.textContent = "¡Copiado!";
          setTimeout(() => {
            btnCopy.textContent = "Copiar Hash";
          }, 1500);
        });
      });
    }
  }

  function renderHashBody(body) {
    if (!body) return "<p>Sin datos de resultado.</p>";
    const md5Match = body.matches_official_reference !== undefined
      ? (body.matches_official_reference ? "COINCIDE (referencia oficial)" : "DIVERGENCIA CRÍTICA")
      : "--";

    return `
      <table class="data-table">
        <tbody>
          <tr>
            <th style="width: 220px;">Algoritmo SHA-256</th>
            <td class="mono-cell">${escapeHtml(body.sha256 || "--")}</td>
          </tr>
          <tr>
            <th>Algoritmo MD5</th>
            <td class="mono-cell">${escapeHtml(body.md5 || "--")}</td>
          </tr>
          <tr>
            <th>Patrón Oficial NIST / CFREDS (MD5)</th>
            <td class="mono-cell">${escapeHtml(body.official_reference_md5 || "aee4fcd9301c03b3b054623ca261959a")} (${escapeHtml(md5Match)})</td>
          </tr>
          <tr>
            <th>Tamaño de la Imagen</th>
            <td class="mono-cell">${body.size_bytes ? Number(body.size_bytes).toLocaleString() + " bytes" : "--"}</td>
          </tr>
          <tr>
            <th>Verificación Criptográfica</th>
            <td>${body.verified === true ? "SATISFACTORIA" : (body.verified === false ? "FALLIDA" : "No solicitada")}</td>
          </tr>
        </tbody>
      </table>
    `;
  }

  function renderMetadataBody(body) {
    if (!body || !body.metadata) return "<p>Sin metadatos de inodo.</p>";
    const m = body.metadata;
    const names = Array.isArray(m.names) ? m.names.join(", ") : (m.names || "--");
    const inodeVal = m.inode || (m.entry_number !== undefined && m.entry_number !== null ? String(m.entry_number) : "--");
    const fileType = m.file_type || (m.is_directory === true ? "Directorio" : (m.is_directory === false ? "Fichero regular" : "--"));
    const allocText = m.allocated ? "Asignado (Allocated)" : "No asignado / Eliminado";
    const sizeText = (m.actual_size_bytes !== undefined && m.actual_size_bytes !== null) ? Number(m.actual_size_bytes).toLocaleString() + " bytes" : "--";
    const parentVal = (m.parent_inode !== undefined && m.parent_inode !== null) ? String(m.parent_inode) : "--";
    const times = m.standard_information_times || m.file_name_times || {};
    const mtimeVal = times.file_modified_utc || m.mtime_utc || "--";
    const atimeVal = times.accessed_utc || m.atime_utc || "--";
    const ctimeVal = times.mft_modified_utc || m.ctime_utc || "--";
    const crtimeVal = times.created_utc || m.crtime_utc || "--";

    return `
      <table class="data-table">
        <tbody>
          <tr>
            <th style="width: 200px;">Número de Entrada / Inodo</th>
            <td class="mono-cell">${escapeHtml(String(inodeVal))}</td>
          </tr>
          <tr>
            <th>Nombres en MFT</th>
            <td class="mono-cell">${escapeHtml(names)}</td>
          </tr>
          <tr>
            <th>Tipo de Fichero</th>
            <td>${escapeHtml(fileType)}</td>
          </tr>
          <tr>
            <th>Estado de Asignación</th>
            <td>${escapeHtml(allocText)}</td>
          </tr>
          <tr>
            <th>Tamaño Real en Bytes</th>
            <td class="mono-cell">${escapeHtml(sizeText)}</td>
          </tr>
          <tr>
            <th>Inodo Padre</th>
            <td class="mono-cell">${escapeHtml(parentVal)}</td>
          </tr>
          <tr>
            <th>Marcas Temporales MACB</th>
            <td class="mono-cell">
              mtime: ${escapeHtml(mtimeVal)}<br>
              atime: ${escapeHtml(atimeVal)}<br>
              ctime: ${escapeHtml(ctimeVal)}<br>
              crtime: ${escapeHtml(crtimeVal)}
            </td>
          </tr>
        </tbody>
      </table>
    `;
  }

  function renderListDirectoryBody(body) {
    const listing = (body && body.listing) ? body.listing : body;
    if (!listing || !Array.isArray(listing.entries)) return "<p>Sin entradas de directorio.</p>";
    const entries = listing.entries;
    const totalEntries = (listing.total_entries !== undefined && listing.total_entries !== null) ? listing.total_entries : entries.length;
    const offsetVal = (listing.offset !== undefined && listing.offset !== null) ? listing.offset : 0;
    const limitVal = (listing.limit !== undefined && listing.limit !== null) ? listing.limit : entries.length;

    let rows = "";
    for (const e of entries) {
      const typeText = e.file_type || e.entry_type || "--";
      const sizeText = (e.size_bytes !== undefined && e.size_bytes !== null) ? Number(e.size_bytes).toLocaleString() : "--";
      const statusText = e.is_deleted === true ? "Eliminado" : (e.is_allocated === false ? "Eliminado" : "Asignado");
      rows += `
        <tr>
          <td class="mono-cell">${escapeHtml(e.inode || "--")}</td>
          <td class="mono-cell">${escapeHtml(e.name || "--")}</td>
          <td>${escapeHtml(typeText)}</td>
          <td class="mono-cell">${escapeHtml(sizeText)}</td>
          <td>${escapeHtml(statusText)}</td>
        </tr>
      `;
    }

    return `
      <p style="font-size: var(--fs-11); color: var(--color-tinta-secundaria); margin-bottom: 6px;">
        Mostrando ${escapeHtml(String(entries.length))} de ${escapeHtml(String(totalEntries))} entradas (offset: ${escapeHtml(String(offsetVal))}, límite: ${escapeHtml(String(limitVal))})
      </p>
      <table class="data-table">
        <thead>
          <tr>
            <th>Inodo</th>
            <th>Nombre</th>
            <th>Tipo</th>
            <th>Tamaño (bytes)</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          ${rows}
        </tbody>
      </table>
    `;
  }

  function renderTimelineBody(body) {
    if (!body || !Array.isArray(body.events)) return "<p>Sin eventos de línea temporal.</p>";
    const events = body.events;

    let rows = "";
    for (const ev of events) {
      rows += `
        <tr>
          <td class="mono-cell">${escapeHtml(ev.timestamp_utc || "--")}</td>
          <td class="mono-cell">${escapeHtml(ev.tag || "--")}</td>
          <td class="mono-cell" style="max-width: 320px; word-break: break-all;">${escapeHtml(ev.file_path || "--")}</td>
          <td class="mono-cell">${escapeHtml(ev.inode || "--")}</td>
          <td class="mono-cell">${ev.size_bytes ? Number(ev.size_bytes).toLocaleString() : "0"}</td>
          <td>${ev.is_allocated ? "Asignado" : "Eliminado"}</td>
        </tr>
      `;
    }

    return `
      <p style="font-size: var(--fs-11); color: var(--color-tinta-secundaria); margin-bottom: 6px;">
        Mostrando ${events.length} de ${escapeHtml(body.total_matching || events.length)} eventos cronológicos normalizados
      </p>
      <table class="data-table">
        <thead>
          <tr>
            <th>Timestamp (UTC)</th>
            <th>Marca</th>
            <th>Ruta del Fichero</th>
            <th>Inodo</th>
            <th>Tamaño</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          ${rows}
        </tbody>
      </table>
    `;
  }

  function renderProvenanceCard(prov) {
    if (!prov) {
      return '<div class="provenance-card"><p class="prov-value-missing">ERROR CRÍTICO: Bloque de procedencia ausente.</p></div>';
    }

    function fieldVal(key) {
      const val = prov[key];
      if (val === undefined || val === null || String(val).trim() === "") {
        return '<span class="prov-value-missing">[CAMPO OBLIGATORIO AUSENTE]</span>';
      }
      return `<span class="prov-value">${escapeHtml(String(val))}</span>`;
    }

    const hashVal = prov.hash || "";
    const isHashMissing = !hashVal || String(hashVal).trim() === "";

    return `
      <div class="provenance-card">
        <div class="provenance-grid">
          <div class="prov-field">
            <span class="prov-label">CASE_ID</span>
            ${fieldVal("case_id")}
          </div>
          <div class="prov-field">
            <span class="prov-label">SOURCE_ID</span>
            ${fieldVal("source_id")}
          </div>
          <div class="prov-field">
            <span class="prov-label">INODO_RUTA</span>
            ${fieldVal("inodo_ruta")}
          </div>
          <div class="prov-field">
            <span class="prov-label">TIMESTAMP_UTC (ANÁLISIS)</span>
            ${fieldVal("timestamp_utc")}
          </div>
          <div class="prov-field" style="grid-column: 1 / -1;">
            <span class="prov-label">RPC_CALL_ID (AUDITORÍA 1:1)</span>
            ${fieldVal("rpc_call_id")}
          </div>
          <div class="prov-hash-row">
            <div style="flex: 1;">
              <span class="prov-label" style="display: block;">HASH ORIGEN DE LA EVIDENCIA</span>
              ${isHashMissing ? '<span class="prov-value-missing">[HASH DE ORIGEN AUSENTE]</span>' : `<span class="prov-value">${escapeHtml(hashVal)}</span>`}
            </div>
            ${!isHashMissing ? `<button class="btn-copy" id="btn-copy-hash" data-hash="${escapeHtml(hashVal)}">Copiar Hash</button>` : ''}
          </div>
        </div>
      </div>
    `;
  }

  function escapeHtml(value) {
    // Evidence is untrusted: every value interpolated into markup goes through here.
    if (value === undefined || value === null) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  window.addEventListener("DOMContentLoaded", init);
})();

