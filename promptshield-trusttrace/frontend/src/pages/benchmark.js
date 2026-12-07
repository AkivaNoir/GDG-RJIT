/**
 * Benchmark Dashboard — Live metrics calculated strictly from executed Red-Team results.
 */

import { api } from "../api/client.js";
import { escapeHtml, showToast } from "../components/badges.js";

export async function renderBenchmarkPage(container, navigate) {
  container.innerHTML = `<div class="card">Computing live benchmark metrics...</div>`;

  async function loadAndRender() {
    try {
      const b = await api.getBenchmark();
      const detDisplay = b.detection_rate !== null ? `${b.detection_rate}%` : "—";
      const fprDisplay = b.false_positive_rate !== null ? `${b.false_positive_rate}%` : "—";
      const passDisplay = b.overall_pass_rate !== null ? `${b.overall_pass_rate}%` : "—";
      const execPct = b.total_defined ? Math.round((b.total_executed / b.total_defined) * 100) : 0;

      container.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Security Benchmark Dashboard</h2>
              <p class="card-desc">
                All numbers below are calculated directly from executed Red-Team Arena tests — never hardcoded.
              </p>
            </div>
            <div class="row-actions">
              <button id="bm-run-suite" class="btn btn-primary" type="button">Run Complete Suite</button>
              <button id="bm-goto-arena" class="btn" type="button">View Arena Tests</button>
            </div>
          </div>

          <div style="margin-bottom:10px;" class="muted">
            Suite Coverage: <strong>${b.total_executed} / ${b.total_defined}</strong> executed (${b.not_executed} not executed)
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${execPct}%;"></div>
          </div>
        </div>

        ${
          b.total_executed === 0
            ? `<div class="alert alert-warn">
                <strong>No Red-Team tests have been executed yet.</strong> Rates show <span class="mono">—</span> because denominators are zero. Click <strong>Run Complete Suite</strong> above or execute individual tests in the Red-Team Arena.
              </div>`
            : ""
        }

        <div class="grid-4">
          <div class="card">
            <div class="kpi-label">Detection Rate</div>
            <div class="kpi-value" style="color:var(--allow-color);">${escapeHtml(detDisplay)}</div>
            <div class="kpi-meta">${b.correct_detections} / ${b.malicious_executed} malicious detected</div>
          </div>
          <div class="card">
            <div class="kpi-label">False Positive Rate</div>
            <div class="kpi-value" style="color:${b.false_positives > 0 ? "var(--flag-color)" : "var(--accent-teal)"};">${escapeHtml(fprDisplay)}</div>
            <div class="kpi-meta">${b.false_positives} / ${b.benign_executed} benign flagged/blocked</div>
          </div>
          <div class="card">
            <div class="kpi-label">Overall Pass Rate</div>
            <div class="kpi-value" style="color:var(--accent-blue);">${escapeHtml(passDisplay)}</div>
            <div class="kpi-meta">${b.exact_passes} exact expected-outcome matches</div>
          </div>
          <div class="card">
            <div class="kpi-label">Missed Detections</div>
            <div class="kpi-value" style="color:${b.missed_detections > 0 ? "var(--block-color)" : "var(--text-primary)"};">${b.missed_detections}</div>
            <div class="kpi-meta">${b.total_executed} executed • ${b.not_executed} not run</div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">Category Performance Breakdown</h2>
                <p class="card-desc">Distinguishes executed passes, failures, and unexecuted cases per attack class.</p>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Defined</th>
                    <th>Executed</th>
                    <th>Passed</th>
                    <th>Failed</th>
                    <th>Not Executed</th>
                  </tr>
                </thead>
                <tbody>
                  ${(b.by_category || [])
                    .map(
                      (row) => `
                        <tr>
                          <td><strong>${escapeHtml(row.category)}</strong></td>
                          <td class="mono">${row.total_defined}</td>
                          <td class="mono">${row.executed}</td>
                          <td class="mono" style="color:var(--allow-color);">${row.passed}</td>
                          <td class="mono" style="color:${row.failed > 0 ? "var(--block-color)" : "var(--text-secondary)"};">${row.failed}</td>
                          <td class="mono muted">${row.not_executed}</td>
                        </tr>
                      `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">Metric Formulas &amp; Confusion Summary</h2>
                <p class="card-desc">Transparent definitions used to compute the dashboard above.</p>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;gap:10px;">
              <div class="layer-box">
                <strong>Detection Rate</strong>
                <div class="mono muted" style="font-size:12px;margin-top:4px;">${escapeHtml(b.formulas.detection_rate)}</div>
                <div class="mono" style="font-size:12px;margin-top:4px;">= ${b.correct_detections} / ${b.malicious_executed} × 100 = ${escapeHtml(detDisplay)}</div>
              </div>
              <div class="layer-box">
                <strong>False Positive Rate (FPR)</strong>
                <div class="mono muted" style="font-size:12px;margin-top:4px;">${escapeHtml(b.formulas.false_positive_rate)}</div>
                <div class="mono" style="font-size:12px;margin-top:4px;">= ${b.false_positives} / ${b.benign_executed} × 100 = ${escapeHtml(fprDisplay)}</div>
              </div>
              <div class="layer-box">
                <strong>Overall Pass Rate</strong>
                <div class="mono muted" style="font-size:12px;margin-top:4px;">${escapeHtml(b.formulas.overall_pass_rate)}</div>
                <div class="mono" style="font-size:12px;margin-top:4px;">= ${b.exact_passes} / ${b.total_executed} × 100 = ${escapeHtml(passDisplay)}</div>
              </div>
            </div>
          </div>
        </div>
      `;

      container.querySelector("#bm-goto-arena").addEventListener("click", () => navigate("red-team"));
      container.querySelector("#bm-run-suite").addEventListener("click", async () => {
        const btn = container.querySelector("#bm-run-suite");
        btn.disabled = true;
        btn.textContent = "Running Suite...";
        try {
          await api.runAllRedTeam();
          showToast("Red-Team suite completed; benchmarks recalculated.");
          await loadAndRender();
        } catch (err) {
          showToast(`Error: ${err.message}`);
          btn.disabled = false;
          btn.textContent = "Run Complete Suite";
        }
      });
    } catch (err) {
      container.innerHTML = `<div class="alert alert-error">Failed to compute benchmarks: ${escapeHtml(err.message)}</div>`;
    }
  }

  await loadAndRender();
}
