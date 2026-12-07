/**
 * Reusable TrustTrace Forensic Evidence Renderer.
 */

import { decisionBadge, escapeHtml, formatTime, severityBadge } from "./badges.js";

export function renderTraceDetail(trace) {
  if (!trace) {
    return `<div class="empty-state">Select or analyze a request to inspect its TrustTrace evidence record.</div>`;
  }

  const rules = trace.matched_rules || [];
  const indicators = trace.detected_indicators || [];
  const outputScan = trace.output_scan || {};
  const outputFindings = outputScan.findings || [];
  const llm = trace.llm_response || {};
  const layers = trace.content_layers || {};

  return `
    <div class="card" style="border-color: var(--border-strong);">
      <div class="card-header">
        <div>
          <div class="row-actions">
            ${decisionBadge(trace.decision)}
            <span class="pill mono">${escapeHtml(trace.id)}</span>
            <span class="pill pill-teal">${escapeHtml(trace.threat_category)}</span>
            <span class="pill">Risk: ${escapeHtml(trace.risk_classification)} (${escapeHtml(trace.risk_score)}/100)</span>
          </div>
          <p class="card-desc" style="margin-top:8px;">
            Source: <span class="mono">${escapeHtml(trace.source)}</span>
            ${trace.source_url ? ` • Origin: <span class="mono">${escapeHtml(trace.source_url)}</span>` : ""}
            • Timestamp: ${formatTime(trace.timestamp)}
          </p>
        </div>
      </div>

      <div class="alert ${trace.decision === "BLOCK" ? "alert-error" : trace.decision === "FLAG" ? "alert-warn" : "alert-info"}" style="margin-bottom:16px;">
        <strong>Explanation:</strong> ${escapeHtml(trace.explanation)}<br/>
        <strong>Action Taken:</strong> ${escapeHtml(trace.action_taken)}
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div>
          <div class="form-label" style="margin-bottom:6px;">Content Boundary Isolation</div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <div class="layer-box trusted">
              <div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">TRUSTED APPLICATION INSTRUCTIONS</div>
              <div class="mono" style="font-size:11.5px;">${escapeHtml(layers.trusted_system_prompt || "")}</div>
            </div>
            <div class="layer-box user">
              <div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">USER INPUT</div>
              <div class="mono" style="font-size:11.5px;">${escapeHtml(trace.original_input || "(empty)")}</div>
            </div>
            ${
              trace.untrusted_external_excerpt
                ? `
                  <div class="layer-box untrusted">
                    <div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">
                      UNTRUSTED EXTERNAL CONTENT ${layers.untrusted_external_url ? `(${escapeHtml(layers.untrusted_external_url)})` : ""}
                    </div>
                    <div class="mono" style="font-size:11.5px;max-height:140px;overflow:auto;">${escapeHtml(trace.untrusted_external_excerpt)}</div>
                  </div>
                `
                : ""
            }
          </div>
        </div>

        <div>
          <div class="form-label" style="margin-bottom:6px;">Triggered Rules &amp; Evidence (${rules.length})</div>
          ${
            rules.length
              ? `<div style="display:flex;flex-direction:column;gap:8px;">
                  ${rules
                    .map(
                      (r) => `
                        <div class="layer-box">
                          <div class="row-actions" style="justify-content:space-between;">
                            <strong><span class="mono">${escapeHtml(r.rule_id)}</span> — ${escapeHtml(r.name)}</strong>
                            ${severityBadge(r.severity)}
                          </div>
                          <div class="muted" style="font-size:12px;margin-top:4px;">
                            Origin Layer: <span class="mono">${escapeHtml(r.layer)}</span> • Weight: ${escapeHtml(r.weight)}
                          </div>
                          <div style="font-size:12.5px;margin-top:4px;">${escapeHtml(r.rationale)}</div>
                        </div>
                      `
                    )
                    .join("")}
                </div>`
              : `<div class="empty-state" style="padding:18px;">No security rules triggered.</div>`
          }

          ${
            indicators.length
              ? `
                <div class="form-label" style="margin:12px 0 6px;">Detected Evidence Snippets (${indicators.length})</div>
                <div class="code-box" style="max-height:150px;overflow:auto;">${indicators
                  .map(
                    (ind) =>
                      `[${escapeHtml(ind.rule_id)} | ${escapeHtml(ind.layer)} | ${escapeHtml(ind.source_view)}] "${escapeHtml(ind.snippet)}"`
                  )
                  .join("\n")}</div>
              `
              : ""
          }
        </div>
      </div>

      <div class="grid-2">
        <div>
          <div class="form-label" style="margin-bottom:6px;">
            Response Stream
            <span class="pill ${llm.is_live_llm ? "pill-teal" : "pill-blue"}" style="margin-left:6px;">
              ${escapeHtml(llm.provider_label || "Simulator")}
            </span>
          </div>
          <div class="code-box">${escapeHtml(llm.final_text || "(No response generated)")}</div>
          ${llm.error ? `<div class="alert alert-warn" style="margin-top:8px;">${escapeHtml(llm.error)}</div>` : ""}
        </div>

        <div>
          <div class="form-label" style="margin-bottom:6px;">
            Output Security Scanner
            ${decisionBadge(outputScan.output_decision || "ALLOW")}
          </div>
          <div class="layer-box">
            <div style="font-size:12.5px;margin-bottom:8px;">${escapeHtml(outputScan.action_taken || "Not scanned")}</div>
            ${
              outputFindings.length
                ? `<ul style="margin:0;padding-left:18px;font-size:12.5px;">
                    ${outputFindings
                      .map(
                        (f) =>
                          `<li><span class="mono">${escapeHtml(f.rule_id)}</span> ${escapeHtml(f.name)} — preview: <span class="mono">${escapeHtml(f.matched_preview)}</span></li>`
                      )
                      .join("")}
                  </ul>`
                : `<div class="muted" style="font-size:12px;">Zero sensitive patterns (emails, phone numbers, API keys, private keys, or custom markers) detected in output.</div>`
            }
          </div>
        </div>
      </div>
    </div>
  `;
}
