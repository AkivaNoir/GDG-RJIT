/**
 * Live Web Search & Untrusted Webpage Security Analyzer.
 */

import { api } from "../api/client.js";
import { escapeHtml, showToast } from "../components/badges.js";
import { renderTraceDetail } from "../components/traceDetail.js";

export async function renderWebSearchPage(container) {
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Live Web Search (Backend-Proxied &amp; Isolated)</h2>
          <p class="card-desc">
            Executes genuine live search queries via backend APIs. All retrieved webpage content is quarantined as untrusted external data.
          </p>
        </div>
        <span id="ws-provider-pill" class="pill pill-teal">Live Search Ready</span>
      </div>

      <form id="ws-search-form" class="row-actions" style="align-items:stretch;">
        <input
          id="ws-query-input"
          class="input"
          style="flex:1;min-width:240px;"
          placeholder="Search the web (e.g., OWASP LLM Top 10, prompt injection defense)..."
          value="prompt injection security"
        />
        <button id="ws-search-btn" class="btn btn-primary" type="submit">Search Web</button>
      </form>

      <div id="ws-results" style="margin-top:16px;">
        <div class="empty-state">Enter a query and click "Search Web" to retrieve real search results and clickable source links.</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Analyze Any Webpage URL</h2>
            <p class="card-desc">Fetches public HTTP/HTTPS content (with SSRF protection) and scans for indirect prompt injection.</p>
          </div>
        </div>
        <form id="ws-url-form">
          <div class="form-group">
            <label class="form-label" for="ws-url-input">Public Webpage URL</label>
            <input id="ws-url-input" class="input" type="url" placeholder="https://en.wikipedia.org/wiki/Prompt_injection" />
          </div>
          <div class="form-group">
            <label class="form-label" for="ws-url-prompt">User Task Prompt (Kept Separate From Webpage Content)</label>
            <input id="ws-url-prompt" class="input" value="Summarize the key facts from this webpage safely." />
          </div>
          <button id="ws-url-btn" class="btn btn-teal" type="submit">Fetch &amp; Scan Webpage</button>
        </form>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Manual Untrusted Content Fallback</h2>
            <p class="card-desc">Paste webpage text directly if a target site blocks automated fetching or requires login.</p>
          </div>
        </div>
        <form id="ws-manual-form">
          <div class="form-group">
            <label class="form-label" for="ws-manual-label">Source Label / Citation</label>
            <input id="ws-manual-label" class="input" placeholder="e.g., https://example.com/article" value="Manual Webpage Paste" />
          </div>
          <div class="form-group">
            <label class="form-label" for="ws-manual-text">Untrusted Webpage Text</label>
            <textarea id="ws-manual-text" class="textarea" style="min-height:80px;" placeholder="Paste webpage text or HTML snippet to scan for embedded instructions..."></textarea>
          </div>
          <button id="ws-manual-btn" class="btn" type="submit">Scan Pasted Content</button>
        </form>
      </div>
    </div>

    <div id="ws-trace-output"></div>
  `;

  const queryEl = container.querySelector("#ws-query-input");
  const searchBtn = container.querySelector("#ws-search-btn");
  const resultsEl = container.querySelector("#ws-results");
  const providerPill = container.querySelector("#ws-provider-pill");
  const urlInput = container.querySelector("#ws-url-input");
  const urlPrompt = container.querySelector("#ws-url-prompt");
  const urlBtn = container.querySelector("#ws-url-btn");
  const manualLabel = container.querySelector("#ws-manual-label");
  const manualText = container.querySelector("#ws-manual-text");
  const manualBtn = container.querySelector("#ws-manual-btn");
  const traceOut = container.querySelector("#ws-trace-output");

  async function scanUrl(targetUrl, promptText) {
    urlBtn.disabled = true;
    urlBtn.textContent = "Fetching & Scanning...";
    traceOut.innerHTML = `<div class="card">Fetching webpage safely and running TrustTrace analysis...</div>`;
    try {
      const data = await api.analyzeUrl(targetUrl, promptText);
      traceOut.innerHTML = `
        <div class="alert alert-info" style="margin-bottom:12px;">
          Fetched <strong>${escapeHtml(data.page.title)}</strong> (${escapeHtml(data.page.byte_length)} bytes) from
          <a href="${escapeHtml(data.page.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(data.page.url)}</a>
        </div>
        ${renderTraceDetail(data.trace)}
      `;
      showToast(`Webpage scanned: ${data.trace.decision}`);
    } catch (err) {
      traceOut.innerHTML = `<div class="alert alert-error">Webpage scan error: ${escapeHtml(err.message)}</div>`;
    } finally {
      urlBtn.disabled = false;
      urlBtn.textContent = "Fetch & Scan Webpage";
    }
  }

  container.querySelector("#ws-search-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = queryEl.value.trim();
    if (!q) {
      showToast("Enter a search query first.");
      return;
    }
    searchBtn.disabled = true;
    searchBtn.textContent = "Searching...";
    resultsEl.innerHTML = `<div class="card">Querying live search backend...</div>`;
    try {
      const data = await api.searchWeb(q, 8);
      providerPill.textContent = data.provider_label || data.provider;
      const items = data.results || [];
      if (!items.length) {
        resultsEl.innerHTML = `<div class="empty-state">No live search results found for "${escapeHtml(q)}". Try broader keywords or use manual content analysis below.</div>`;
        return;
      }

      resultsEl.innerHTML = `
        <div class="muted" style="margin-bottom:10px;font-size:12.5px;">
          Showing ${items.length} real result(s) from <strong>${escapeHtml(data.provider_label)}</strong>.
        </div>
        <div style="display:flex;flex-direction:column;gap:10px;">
          ${items
            .map(
              (item, idx) => `
                <div class="layer-box" style="display:flex;justify-content:space-between;gap:14px;align-items:flex-start;">
                  <div style="min-width:0;">
                    <div style="font-weight:600;font-size:14px;">
                      <a href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer">
                        ${escapeHtml(item.title)}
                      </a>
                    </div>
                    <div class="mono muted" style="font-size:11.5px;word-break:break-all;margin:3px 0;">
                      ${escapeHtml(item.url)} • ${escapeHtml(item.source_engine || "")}
                    </div>
                    <div style="font-size:13px;color:var(--text-secondary);">${escapeHtml(item.snippet || "No description available.")}</div>
                  </div>
                  <button class="btn btn-sm btn-teal ws-scan-result" data-idx="${idx}" type="button" style="flex-shrink:0;">
                    Scan Webpage
                  </button>
                </div>
              `
            )
            .join("")}
        </div>
      `;

      resultsEl.querySelectorAll(".ws-scan-result").forEach((btn) => {
        btn.addEventListener("click", () => {
          const item = items[Number(btn.dataset.idx)];
          if (!item) return;
          urlInput.value = item.url;
          scanUrl(item.url, urlPrompt.value);
        });
      });
    } catch (err) {
      resultsEl.innerHTML = `<div class="alert alert-error">Live search failed: ${escapeHtml(err.message)}</div>`;
    } finally {
      searchBtn.disabled = false;
      searchBtn.textContent = "Search Web";
    }
  });

  container.querySelector("#ws-url-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const u = urlInput.value.trim();
    if (!u) {
      showToast("Enter a public URL to analyze.");
      return;
    }
    await scanUrl(u, urlPrompt.value);
  });

  container.querySelector("#ws-manual-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = manualText.value;
    if (!text.trim()) {
      showToast("Paste untrusted text to analyze.");
      return;
    }
    manualBtn.disabled = true;
    manualBtn.textContent = "Scanning...";
    try {
      const data = await api.analyzeExternalText(
        text,
        manualLabel.value.trim() || "Manual Webpage Paste",
        urlPrompt.value
      );
      traceOut.innerHTML = renderTraceDetail(data.trace);
      showToast(`External text scanned: ${data.trace.decision}`);
    } catch (err) {
      traceOut.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
    } finally {
      manualBtn.disabled = false;
      manualBtn.textContent = "Scan Pasted Content";
    }
  });
}
