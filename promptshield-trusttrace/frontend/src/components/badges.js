/**
 * Reusable UI formatting and escaping helpers.
 */

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function decisionBadge(decision) {
  const safe = escapeHtml(decision || "UNKNOWN");
  return `<span class="badge badge-${safe}">${safe}</span>`;
}

export function statusBadge(status) {
  const safe = escapeHtml(status || "NOT_EXECUTED");
  const label = safe === "NOT_EXECUTED" ? "NOT EXECUTED" : safe;
  return `<span class="badge badge-${safe}">${label}</span>`;
}

export function severityBadge(severity) {
  const sev = String(severity || "low").toLowerCase();
  return `<span class="badge badge-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span>`;
}

export function formatTime(isoString) {
  if (!isoString) return "—";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return escapeHtml(isoString);
  return dt.toLocaleString();
}

export function showToast(message) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}
