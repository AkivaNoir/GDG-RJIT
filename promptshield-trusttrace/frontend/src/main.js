/**
 * Application entry point and client-side router for PromptShield: TrustTrace.
 */

import { api } from "./api/client.js";
import { NAV_ITEMS, renderSidebar } from "./components/sidebar.js";
import { renderBenchmarkPage } from "./pages/benchmark.js";
import { renderOverviewPage } from "./pages/overview.js";
import { renderPlaygroundPage } from "./pages/playground.js";
import { renderRedTeamPage } from "./pages/redTeam.js";
import { renderSettingsPage } from "./pages/settings.js";
import { renderTrustTracePage } from "./pages/trustTrace.js";
import { renderWebSearchPage } from "./pages/webSearch.js";

const sidebarEl = document.getElementById("sidebar");
const topbarEl = document.getElementById("topbar");
const contentEl = document.getElementById("page-content");

let currentRoute = "overview";
let healthStatus = null;

function getRouteFromHash() {
  const raw = window.location.hash.replace(/^#\/?/, "").trim();
  const valid = NAV_ITEMS.some((i) => i.id === raw);
  return valid ? raw : "overview";
}

function renderTopbar(routeId) {
  const meta = NAV_ITEMS.find((i) => i.id === routeId) || NAV_ITEMS[0];
  topbarEl.innerHTML = `
    <div class="topbar-left">
      <button id="mobile-menu-toggle" class="mobile-menu-btn" type="button" aria-label="Toggle Menu">Menu</button>
      <div>
        <h1 class="page-title">${meta.label}</h1>
        <p class="page-subtitle">${meta.subtitle}</p>
      </div>
    </div>
    <div class="topbar-pills">
      <span class="pill pill-teal">TrustTrace Explainable Security</span>
      <span class="pill pill-blue">${healthStatus ? `Mode: ${healthStatus.mode}` : "Connecting..."}</span>
    </div>
  `;

  const menuBtn = topbarEl.querySelector("#mobile-menu-toggle");
  if (menuBtn) {
    menuBtn.addEventListener("click", () => {
      sidebarEl.classList.toggle("open");
    });
  }
}

async function refreshHealth() {
  try {
    healthStatus = await api.health();
  } catch {
    healthStatus = { status: "offline", mode: "offline", llm_provider: "unknown", search_provider: "unknown" };
  }
}

async function navigate(routeId, param = null) {
  currentRoute = NAV_ITEMS.some((i) => i.id === routeId) ? routeId : "overview";
  if (window.location.hash !== `#/${currentRoute}`) {
    window.location.hash = `#/${currentRoute}`;
  }
  sidebarEl.classList.remove("open");

  renderSidebar(sidebarEl, currentRoute, healthStatus, (r) => navigate(r));
  renderTopbar(currentRoute);

  switch (currentRoute) {
    case "overview":
      await renderOverviewPage(contentEl, navigate);
      break;
    case "playground":
      await renderPlaygroundPage(contentEl);
      break;
    case "web-search":
      await renderWebSearchPage(contentEl);
      break;
    case "trusttrace":
      await renderTrustTracePage(contentEl, param);
      break;
    case "red-team":
      await renderRedTeamPage(contentEl, navigate);
      break;
    case "benchmark":
      await renderBenchmarkPage(contentEl, navigate);
      break;
    case "settings":
      await renderSettingsPage(contentEl, async () => {
        await refreshHealth();
        renderSidebar(sidebarEl, currentRoute, healthStatus, (r) => navigate(r));
      });
      break;
    default:
      await renderOverviewPage(contentEl, navigate);
  }
}

window.addEventListener("hashchange", () => {
  const next = getRouteFromHash();
  if (next !== currentRoute) {
    navigate(next);
  }
});

(async () => {
  await refreshHealth();
  await navigate(getRouteFromHash());
})();
