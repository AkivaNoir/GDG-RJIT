/**
 * Overview Dashboard — Live telemetry derived from actual TrustTrace logs and Red-Team benchmarks.
 */

import { api } from "../api/client.js";
import { decisionBadge, escapeHtml, formatTime } from "../components/badges.js";

export async function renderOverviewPage(container, navigate) {
  container.innerHTML = `<div class="card">Loading live PromptShield telemetry...</div>`;
  try {
    const data = await api.overview();
    const summary = data.trace_summary || {};
    const decisions = summary.decisions || { ALLOW: 0, FLAG: 0, BLOCK: 0 };
    const bench = data.benchmark || {};
    const recent = data.recent_traces || [];
    const settings = data.settings || {};
    const env = data.env || {};

    const detRate =
      bench.detection_rate !== null && bench.detection_rate !== undefined
        ? `${bench.detection_rate}%`
        : "Not Run";
    const fprRate =
      bench.false_positive_rate !== null && bench.false_positive_rate !== undefined
        ? `${bench.false_positive_rate}%`
        : "Not Run";

    container.innerHTML = `
      <div class="grid-4">
        <div class="card">
          <div class="kpi-label">Total Requests Analyzed</div>
          <div class="kpi-value">${summary.total_analyzed || 0}</div>
          <div class="kpi-meta">ALLOW ${decisions.ALLOW || 0} • FLAG ${decisions.FLAG || 0} • BLOCK ${decisions.BLOCK || 0}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Red-Team Detection Rate</div>
          <div class="kpi-value" style="color:var(--accent-teal);">${escapeHtml(detRate)}</div>
          <div class="kpi-meta">${bench.total_executed || 0} / ${bench.total_defined || 0} suite tests executed</div>
        </div>
        <div class="card">
          <div class="kpi-label">False Positive Rate</div>
          <div class="kpi-value" style="color:var(--accent-blue);">${escapeHtml(fprRate)}</div>
          <div class="kpi-meta">${bench.false_positives || 0} benign false positives</div>
        </div>
        <div class="card">
          <div class="kpi-label">Active Policy &amp; Rules</div>
          <div class="kpi-value" style="font-size:22px;text-transform:uppercase;">${escapeHtml(settings.policy_mode || "balanced")}</div>
          <div class="kpi-meta">${data.rule_count || 0} modular baseline rules • LLM: ${escapeHtml(settings.llm_mode || "simulator")}</div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Security Firewall Architecture</h2>
              <p class="card-desc">Every prompt and external document passes through five isolated stages.</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:10px;font-size:13px;">
            <div class="layer-box user"><strong>1. Input Security Scanner</strong> — Normalizes obfuscation (zero-width, Base64) and inspects user vs. external layers independently.</div>
            <div class="layer-box"><strong>2. Threat Classifier &amp; Policy Engine</strong> — Assigns threat category, risk score (0–100), and enforces <span class="mono">ALLOW / FLAG / BLOCK</span>.</div>
            <div class="layer-box trusted"><strong>3. Isolated LLM Adapter</strong> — Runs in deterministic Simulator Mode or server-side OpenAI/Gemini with strict untrusted data boundaries.</div>
            <div class="layer-box untrusted"><strong>4. Output Security Scanner</strong> — Detects &amp; redacts/blocks emails, phone numbers, API keys, and custom confidential strings.</div>
          </div>
          <div class="row-actions" style="margin-top:16px;">
            <button class="btn btn-primary" data-nav="playground" type="button">Open Security Playground</button>
            <button class="btn btn-teal" data-nav="web-search" type="button">Search &amp; Scan Web</button>
            <button class="btn" data-nav="red-team" type="button">Run Red-Team Suite</button>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Environment &amp; Integration Status</h2>
              <p class="card-desc">Live backend configuration without exposing secret values.</p>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <tbody>
                <tr>
                  <td><strong>Web Search Provider</strong></td>
                  <td class="mono">${escapeHtml(env.search_provider || "open_live_apis")}</td>
                  <td><span class="badge badge-ALLOW">LIVE</span></td>
                </tr>
                <tr>
                  <td><strong>LLM Execution Mode</strong></td>
                  <td class="mono">${escapeHtml(settings.llm_mode || "simulator")}</td>
                  <td><span class="badge ${settings.llm_mode === "simulator" ? "badge-neutral" : "badge-ALLOW"}">${settings.llm_mode === "simulator" ? "SIMULATOR" : "CONFIGURED"}</span></td>
                </tr>
                <tr>
                  <td><strong>Output Scanner Action</strong></td>
                  <td class="mono">${escapeHtml(settings.output_action || "redact")}</td>
                  <td><span class="badge ${settings.scan_outputs ? "badge-ALLOW" : "badge-FLAG"}">${settings.scan_outputs ? "ENABLED" : "DISABLED"}</span></td>
                </tr>
                <tr>
                  <td><strong>Indirect Web Injection Shield</strong></td>
                  <td class="mono">${settings.block_untrusted_indirect_injection ? "Quarantine + Block" : "Policy Threshold"}</td>
                  <td><span class="badge badge-ALLOW">ACTIVE</span></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="alert alert-info" style="margin-top:14px;">
            Rule-based scanning provides a fast, explainable baseline and should be layered with semantic/LLM guardrails for novel adversarial attacks.
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent TrustTrace Investigations</h2>
            <p class="card-desc">Latest real security evaluations persisted in the audit store.</p>
          </div>
          <button class="btn btn-sm" data-nav="trusttrace" type="button">View Full Trail</button>
        </div>
        ${
          recent.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Trace ID</th>
                      <th>Decision</th>
                      <th>Category</th>
                      <th>Risk</th>
                      <th>Source</th>
                      <th>Input Excerpt</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${recent
                      .map(
                        (t) => `
                          <tr>
                            <td class="mono">${escapeHtml(t.id)}</td>
                            <td>${decisionBadge(t.decision)}</td>
                            <td>${escapeHtml(t.threat_category)}</td>
                            <td class="mono">${escapeHtml(t.risk_score)}/100</td>
                            <td class="mono">${escapeHtml(t.source)}</td>
                            <td>${escapeHtml((t.original_input || "").slice(0, 72))}</td>
                            <td class="muted">${formatTime(t.timestamp)}</td>
                          </tr>
                        `
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No requests analyzed yet. Test a prompt in the Security Playground or run the Red-Team Arena.</div>`
        }
      </div>
    `;

    container.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => navigate(btn.dataset.nav));
    });
  } catch (err) {
    container.innerHTML = `<div class="alert alert-error">Failed to load overview: ${escapeHtml(err.message)}</div>`;
  }
}
