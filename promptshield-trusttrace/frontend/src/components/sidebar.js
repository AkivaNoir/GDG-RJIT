/**
 * Primary navigation sidebar with the 7 required PromptShield sections.
 */

import { escapeHtml } from "./badges.js";

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: "01", subtitle: "Live firewall posture & telemetry" },
  { id: "playground", label: "Security Playground", icon: "02", subtitle: "Test prompts, external inputs & output scanning" },
  { id: "web-search", label: "Web Search", icon: "03", subtitle: "Live web search & untrusted webpage inspection" },
  { id: "trusttrace", label: "TrustTrace Evidence Trail", icon: "04", subtitle: "Explainable forensic records & audit history" },
  { id: "red-team", label: "Red-Team Arena", icon: "05", subtitle: "Adversarial & benign verification suite" },
  { id: "benchmark", label: "Benchmark Dashboard", icon: "06", subtitle: "Measured detection & false-positive metrics" },
  { id: "settings", label: "Settings", icon: "07", subtitle: "Policy thresholds, LLM mode & confidential rules" },
];

export function renderSidebar(container, activeRoute, healthStatus, onSelect) {
  const isOnline = healthStatus && healthStatus.status === "ok";
  const llmText = healthStatus ? healthStatus.llm_provider : "simulator";
  const searchText = healthStatus ? healthStatus.search_provider : "checking";

  container.innerHTML = `
    <div class="brand">
      <div class="brand-mark">PS</div>
      <div>
        <div class="brand-title">PromptShield</div>
        <div class="brand-sub">TrustTrace Firewall</div>
      </div>
    </div>

    <nav class="nav-list" aria-label="Main sections">
      ${NAV_ITEMS.map(
        (item) => `
          <button
            class="nav-item ${item.id === activeRoute ? "active" : ""}"
            data-route="${item.id}"
            type="button"
          >
            <span class="nav-icon">${item.icon}</span>
            <span>${escapeHtml(item.label)}</span>
          </button>
        `
      ).join("")}
    </nav>

    <div class="sidebar-footer">
      <div>
        <span class="status-dot ${isOnline ? "" : "offline"}"></span>
        <strong>${isOnline ? "Firewall API Online" : "API Unreachable"}</strong>
      </div>
      <div class="muted" style="margin-top:6px;">
        LLM: <span class="mono">${escapeHtml(llmText)}</span><br/>
        Search: <span class="mono">${escapeHtml(searchText)}</span>
      </div>
    </div>
  `;

  container.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      onSelect(btn.dataset.route);
    });
  });
}
