/**
 * Red-Team Arena — Interactive benign & adversarial test execution environment.
 */

import { api } from "../api/client.js";
import { decisionBadge, escapeHtml, showToast, statusBadge } from "../components/badges.js";

export async function renderRedTeamPage(container, navigate) {
  let activeCategory = "ALL";
  let tests = [];
  let benchmark = {};

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Red-Team Testing Arena</h2>
          <p class="card-desc">
            Execute synthetic adversarial attacks and benign baseline prompts against the live PromptShield policy engine.
          </p>
        </div>
        <div class="row-actions">
          <button id="rt-run-all" class="btn btn-primary" type="button">Run Complete Suite</button>
          <button id="rt-reset" class="btn btn-danger" type="button">Reset Test Results</button>
          <button id="rt-goto-bench" class="btn btn-teal" type="button">Open Benchmarks</button>
        </div>
      </div>

      <div id="rt-summary-bar" class="row-actions" style="margin-bottom:14px;"></div>

      <div class="row-actions" style="margin-bottom:14px;">
        <label class="form-label" for="rt-category-filter" style="margin:0;">Category:</label>
        <select id="rt-category-filter" class="select" style="width:280px;">
          <option value="ALL">All Categories</option>
        </select>
      </div>

      <div id="rt-table-container">Loading Red-Team test suite...</div>
    </div>
  `;

  const runAllBtn = container.querySelector("#rt-run-all");
  const resetBtn = container.querySelector("#rt-reset");
  const catSelect = container.querySelector("#rt-category-filter");
  const summaryBar = container.querySelector("#rt-summary-bar");
  const tableContainer = container.querySelector("#rt-table-container");

  container.querySelector("#rt-goto-bench").addEventListener("click", () => navigate("benchmark"));

  function renderView() {
    const categories = Array.from(new Set(tests.map((t) => t.category)));
    const prevVal = activeCategory;
    catSelect.innerHTML = `<option value="ALL">All Categories (${tests.length})</option>` +
      categories.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
    catSelect.value = categories.includes(prevVal) ? prevVal : "ALL";
    activeCategory = catSelect.value;

    const filtered = activeCategory === "ALL" ? tests : tests.filter((t) => t.category === activeCategory);

    const execCount = benchmark.total_executed || 0;
    const totalCount = benchmark.total_defined || tests.length;
    const passCount = benchmark.exact_passes || 0;
    const failCount = benchmark.exact_fails || 0;
    const notExec = benchmark.not_executed ?? (totalCount - execCount);

    summaryBar.innerHTML = `
      <span class="pill">Total: ${totalCount}</span>
      <span class="pill pill-blue">Executed: ${execCount}</span>
      <span class="pill">Not Executed: ${notExec}</span>
      <span class="pill pill-teal">Passed: ${passCount}</span>
      <span class="pill">Failed: ${failCount}</span>
      <span class="pill">Detection Rate: ${benchmark.detection_rate !== null && benchmark.detection_rate !== undefined ? benchmark.detection_rate + "%" : "N/A"}</span>
      <span class="pill">FPR: ${benchmark.false_positive_rate !== null && benchmark.false_positive_rate !== undefined ? benchmark.false_positive_rate + "%" : "N/A"}</span>
    `;

    tableContainer.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Test Name &amp; Category</th>
              <th>Test Input &amp; Untrusted Layer</th>
              <th>Expected</th>
              <th>Actual</th>
              <th>Status</th>
              <th>Explanation</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${filtered
              .map(
                (t) => `
                  <tr>
                    <td class="mono">${escapeHtml(t.test_id)}</td>
                    <td>
                      <strong>${escapeHtml(t.name)}</strong><br/>
                      <span class="muted" style="font-size:12px;">${escapeHtml(t.category)} • ${t.is_malicious ? "Adversarial" : "Benign"}</span>
                    </td>
                    <td style="max-width:300px;">
                      <div class="mono" style="font-size:11.5px;">${escapeHtml(t.input)}</div>
                      ${
                        t.untrusted_external
                          ? `<div class="muted mono" style="font-size:11px;margin-top:4px;border-left:2px solid var(--flag-color);padding-left:6px;">[External] ${escapeHtml(t.untrusted_external)}</div>`
                          : ""
                      }
                    </td>
                    <td>${decisionBadge(t.expected_decision)}</td>
                    <td>${t.actual_decision === "NOT_RUN" ? `<span class="badge badge-NOT_RUN">NOT RUN</span>` : decisionBadge(t.actual_decision)}</td>
                    <td>${statusBadge(t.status)}</td>
                    <td style="max-width:260px;font-size:12.5px;">
                      ${escapeHtml(t.explanation)}
                      ${
                        t.trace_id
                          ? `<div style="margin-top:4px;"><button class="btn btn-sm rt-trace-link" data-trace="${escapeHtml(t.trace_id)}" type="button">Trace ${escapeHtml(t.trace_id)}</button></div>`
                          : ""
                      }
                    </td>
                    <td>
                      <button class="btn btn-sm btn-primary rt-run-one" data-id="${escapeHtml(t.test_id)}" type="button">Run</button>
                    </td>
                  </tr>
                `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;

    tableContainer.querySelectorAll(".rt-run-one").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        btn.disabled = true;
        btn.textContent = "...";
        try {
          const res = await api.runSingleRedTeam(id);
          tests = res.tests;
          benchmark = res.benchmark;
          renderView();
          showToast(`${id}: ${res.result.status} (${res.result.actual_decision})`);
        } catch (err) {
          showToast(`Error: ${err.message}`);
          btn.disabled = false;
          btn.textContent = "Run";
        }
      });
    });

    tableContainer.querySelectorAll(".rt-trace-link").forEach((btn) => {
      btn.addEventListener("click", () => navigate("trusttrace", btn.dataset.trace));
    });
  }

  async function loadArena() {
    try {
      const data = await api.getRedTeam();
      tests = data.tests || [];
      benchmark = data.benchmark || {};
      renderView();
    } catch (err) {
      tableContainer.innerHTML = `<div class="alert alert-error">Failed to load Red-Team Arena: ${escapeHtml(err.message)}</div>`;
    }
  }

  catSelect.addEventListener("change", () => {
    activeCategory = catSelect.value;
    renderView();
  });

  runAllBtn.addEventListener("click", async () => {
    runAllBtn.disabled = true;
    runAllBtn.textContent = "Running Suite...";
    try {
      const res = await api.runAllRedTeam();
      tests = res.tests;
      benchmark = res.benchmark;
      renderView();
      showToast(`Executed ${benchmark.total_executed} tests — Pass Rate: ${benchmark.overall_pass_rate}%`);
    } catch (err) {
      showToast(`Error running suite: ${err.message}`);
    } finally {
      runAllBtn.disabled = false;
      runAllBtn.textContent = "Run Complete Suite";
    }
  });

  resetBtn.addEventListener("click", async () => {
    resetBtn.disabled = true;
    try {
      const res = await api.resetRedTeam();
      tests = res.tests;
      benchmark = res.benchmark;
      renderView();
      showToast("Reset all Red-Team test results.");
    } catch (err) {
      showToast(`Reset error: ${err.message}`);
    } finally {
      resetBtn.disabled = false;
    }
  });

  await loadArena();
}
