/**
 * TrustTrace Evidence Trail — Searchable, filterable forensic audit history.
 */

import { api } from "../api/client.js";
import { decisionBadge, escapeHtml, formatTime, showToast } from "../components/badges.js";
import { renderTraceDetail } from "../components/traceDetail.js";

export async function renderTrustTracePage(container, initialTraceId = null) {
  let decisionFilter = "ALL";
  let sourceFilter = "ALL";
  let searchQuery = "";
  let selectedTrace = null;
  let traces = [];

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">TrustTrace Forensic Audit Trail</h2>
          <p class="card-desc">Inspect every security decision, content layer boundary, triggered rule, and supporting evidence.</p>
        </div>
        <div class="row-actions">
          <button id="tt-export-btn" class="btn btn-sm" type="button">Export JSON</button>
          <button id="tt-clear-btn" class="btn btn-sm btn-danger" type="button">Clear Audit Log</button>
        </div>
      </div>

      <div class="row-actions" style="margin-bottom:14px;">
        <select id="tt-decision-filter" class="select" style="width:160px;">
          <option value="ALL">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="FLAG">FLAG</option>
          <option value="BLOCK">BLOCK</option>
        </select>
        <select id="tt-source-filter" class="select" style="width:180px;">
          <option value="ALL">All Sources</option>
          <option value="playground">Playground</option>
          <option value="web_search_url">Web Search URL</option>
          <option value="web_search_text">Web Search Text</option>
          <option value="red_team">Red-Team Arena</option>
        </select>
        <input id="tt-search-input" class="input" style="flex:1;min-width:200px;" placeholder="Filter by trace ID, prompt text, or threat category..." />
        <button id="tt-refresh-btn" class="btn btn-sm" type="button">Refresh</button>
      </div>

      <div id="tt-table-area">Loading TrustTrace records...</div>
    </div>

    <div id="tt-detail-area"></div>
  `;

  const decEl = container.querySelector("#tt-decision-filter");
  const srcEl = container.querySelector("#tt-source-filter");
  const searchEl = container.querySelector("#tt-search-input");
  const tableArea = container.querySelector("#tt-table-area");
  const detailArea = container.querySelector("#tt-detail-area");

  async function loadTraces() {
    try {
      const data = await api.listTraces({
        decision: decisionFilter,
        source: sourceFilter,
        search: searchQuery,
        limit: 100,
      });
      traces = data.traces || [];
      if (initialTraceId) {
        const match = traces.find((t) => t.id === initialTraceId);
        if (match) selectedTrace = match;
        initialTraceId = null;
      } else if (!selectedTrace && traces.length) {
        selectedTrace = traces[0];
      }

      if (!traces.length) {
        tableArea.innerHTML = `<div class="empty-state">No matching TrustTrace records found.</div>`;
        detailArea.innerHTML = renderTraceDetail(null);
        return;
      }

      tableArea.innerHTML = `
        <div class="table-wrap" style="max-height:320px;overflow:auto;">
          <table>
            <thead>
              <tr>
                <th>Trace ID</th>
                <th>Decision</th>
                <th>Threat Category</th>
                <th>Risk</th>
                <th>Source</th>
                <th>Input Preview</th>
                <th>Timestamp</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              ${traces
                .map(
                  (t) => `
                    <tr>
                      <td class="mono">${escapeHtml(t.id)}</td>
                      <td>${decisionBadge(t.decision)}</td>
                      <td>${escapeHtml(t.threat_category)}</td>
                      <td class="mono">${escapeHtml(t.risk_score)}/100</td>
                      <td class="mono">${escapeHtml(t.source)}</td>
                      <td>${escapeHtml((t.original_input || "").slice(0, 65))}</td>
                      <td class="muted">${formatTime(t.timestamp)}</td>
                      <td><button class="btn btn-sm tt-view-btn" data-id="${escapeHtml(t.id)}" type="button">Inspect</button></td>
                    </tr>
                  `
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `;

      tableArea.querySelectorAll(".tt-view-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const found = traces.find((item) => item.id === btn.dataset.id);
          if (found) {
            selectedTrace = found;
            detailArea.innerHTML = renderTraceDetail(selectedTrace);
          }
        });
      });

      detailArea.innerHTML = renderTraceDetail(selectedTrace);
    } catch (err) {
      tableArea.innerHTML = `<div class="alert alert-error">Failed to load audit records: ${escapeHtml(err.message)}</div>`;
    }
  }

  decEl.addEventListener("change", () => {
    decisionFilter = decEl.value;
    loadTraces();
  });
  srcEl.addEventListener("change", () => {
    sourceFilter = srcEl.value;
    loadTraces();
  });
  searchEl.addEventListener("input", () => {
    searchQuery = searchEl.value;
    loadTraces();
  });
  container.querySelector("#tt-refresh-btn").addEventListener("click", loadTraces);

  container.querySelector("#tt-export-btn").addEventListener("click", () => {
    if (!traces.length) {
      showToast("No TrustTrace records to export.");
      return;
    }
    const blob = new Blob([JSON.stringify(traces, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "promptshield-trusttrace-audit.json";
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Exported ${traces.length} TrustTrace record(s).`);
  });

  container.querySelector("#tt-clear-btn").addEventListener("click", async () => {
    try {
      const res = await api.clearTraces();
      selectedTrace = null;
      showToast(`Cleared ${res.deleted || 0} audit record(s).`);
      loadTraces();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  });

  await loadTraces();
}
