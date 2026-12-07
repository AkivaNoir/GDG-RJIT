/**
 * Settings — Policy thresholds, Output Scanner behavior, LLM Adapter mode, and API status.
 */

import { api } from "../api/client.js";
import { escapeHtml, showToast } from "../components/badges.js";

export async function renderSettingsPage(container, onSettingsChanged) {
  container.innerHTML = `<div class="card">Loading security configuration...</div>`;

  try {
    const data = await api.getSettings();
    const s = data.settings;
    const env = data.env;

    container.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Firewall Policy &amp; Guardrail Settings</h2>
              <p class="card-desc">Adjust decision strictness, output sanitization, and trusted system instructions.</p>
            </div>
          </div>

          <form id="settings-form">
            <div class="form-group">
              <label class="form-label" for="st-policy-mode">Policy Enforcement Mode</label>
              <select id="st-policy-mode" class="select">
                <option value="permissive" ${s.policy_mode === "permissive" ? "selected" : ""}>Permissive (Flag >= 40, Block >= 80)</option>
                <option value="balanced" ${s.policy_mode === "balanced" ? "selected" : ""}>Balanced (Flag >= 25, Block >= 60)</option>
                <option value="strict" ${s.policy_mode === "strict" ? "selected" : ""}>Strict (Flag >= 15, Block >= 40 or High/Critical)</option>
              </select>
            </div>

            <div class="form-group">
              <label class="form-label" for="st-output-action">Output Security Scanner Action</label>
              <select id="st-output-action" class="select">
                <option value="redact" ${s.output_action === "redact" ? "selected" : ""}>Redact sensitive values and FLAG</option>
                <option value="block" ${s.output_action === "block" ? "selected" : ""}>Block entire response on sensitive match</option>
                <option value="warn" ${s.output_action === "warn" ? "selected" : ""}>Warn only (preserve text, FLAG)</option>
              </select>
            </div>

            <div class="form-group">
              <label class="form-label" for="st-llm-mode">LLM Execution Adapter</label>
              <select id="st-llm-mode" class="select">
                <option value="simulator" ${s.llm_mode === "simulator" ? "selected" : ""}>Simulator Mode (Offline Deterministic — No API Key Required)</option>
                <option value="openai" ${s.llm_mode === "openai" ? "selected" : ""}>Live OpenAI API (requires OPENAI_API_KEY in backend env)</option>
                <option value="gemini" ${s.llm_mode === "gemini" ? "selected" : ""}>Live Gemini API (requires GEMINI_API_KEY in backend env)</option>
              </select>
            </div>

            <div class="form-group">
              <label class="row-actions" style="cursor:pointer;">
                <input id="st-scan-outputs" type="checkbox" ${s.scan_outputs ? "checked" : ""} />
                <span>Enable Output Security Scanner on outgoing responses</span>
              </label>
            </div>

            <div class="form-group">
              <label class="row-actions" style="cursor:pointer;">
                <input id="st-block-indirect" type="checkbox" ${s.block_untrusted_indirect_injection ? "checked" : ""} />
                <span>Auto-block high/critical indirect instructions inside untrusted external content</span>
              </label>
            </div>

            <div class="form-group">
              <label class="form-label" for="st-system-prompt">Trusted Application System Prompt</label>
              <textarea id="st-system-prompt" class="textarea" style="min-height:90px;">${escapeHtml(s.system_prompt)}</textarea>
            </div>

            <div class="form-group">
              <label class="form-label" for="st-conf-patterns">Custom Confidential Markers (one prefix/token per line)</label>
              <textarea id="st-conf-patterns" class="textarea" style="min-height:76px;">${escapeHtml((s.confidential_patterns || []).join("\n"))}</textarea>
            </div>

            <button id="st-save-btn" class="btn btn-primary" type="submit">Save Policy Settings</button>
          </form>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Server-Side Credentials &amp; Provider Readiness</h2>
              <p class="card-desc">API keys are read strictly from backend environment variables and never sent to the browser.</p>
            </div>
          </div>

          <div class="table-wrap" style="margin-bottom:16px;">
            <table>
              <thead>
                <tr>
                  <th>Integration</th>
                  <th>Env Variable</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Open Live Web Search (Wikipedia + HN + DDG)</td>
                  <td class="mono">Built-in (Zero Key)</td>
                  <td><span class="badge badge-ALLOW">ACTIVE</span></td>
                </tr>
                <tr>
                  <td>Tavily Web Search</td>
                  <td class="mono">TAVILY_API_KEY</td>
                  <td>${env.search_api_keys_configured.tavily ? `<span class="badge badge-ALLOW">SET</span>` : `<span class="badge badge-neutral">NOT SET</span>`}</td>
                </tr>
                <tr>
                  <td>Serper Google Search</td>
                  <td class="mono">SERPER_API_KEY</td>
                  <td>${env.search_api_keys_configured.serper ? `<span class="badge badge-ALLOW">SET</span>` : `<span class="badge badge-neutral">NOT SET</span>`}</td>
                </tr>
                <tr>
                  <td>Brave Search API</td>
                  <td class="mono">BRAVE_SEARCH_API_KEY</td>
                  <td>${env.search_api_keys_configured.brave ? `<span class="badge badge-ALLOW">SET</span>` : `<span class="badge badge-neutral">NOT SET</span>`}</td>
                </tr>
                <tr>
                  <td>OpenAI Live LLM</td>
                  <td class="mono">OPENAI_API_KEY</td>
                  <td>${env.llm_api_keys_configured.openai ? `<span class="badge badge-ALLOW">SET</span>` : `<span class="badge badge-neutral">NOT SET</span>`}</td>
                </tr>
                <tr>
                  <td>Google Gemini Live LLM</td>
                  <td class="mono">GEMINI_API_KEY</td>
                  <td>${env.llm_api_keys_configured.gemini ? `<span class="badge badge-ALLOW">SET</span>` : `<span class="badge badge-neutral">NOT SET</span>`}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="alert alert-info">
            To switch from Simulator or Open Live Web Search to a paid API provider, configure the environment variables in a local <span class="mono">.env</span> file (see <span class="mono">.env.example</span>) and restart the backend server.
          </div>
        </div>
      </div>
    `;

    container.querySelector("#settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const saveBtn = container.querySelector("#st-save-btn");
      saveBtn.disabled = true;
      saveBtn.textContent = "Saving...";
      try {
        const patterns = container
          .querySelector("#st-conf-patterns")
          .value.split(/\r?\n/)
          .map((x) => x.trim())
          .filter(Boolean);

        await api.updateSettings({
          policy_mode: container.querySelector("#st-policy-mode").value,
          output_action: container.querySelector("#st-output-action").value,
          llm_mode: container.querySelector("#st-llm-mode").value,
          scan_outputs: container.querySelector("#st-scan-outputs").checked,
          block_untrusted_indirect_injection: container.querySelector("#st-block-indirect").checked,
          system_prompt: container.querySelector("#st-system-prompt").value,
          confidential_patterns: patterns,
        });
        showToast("Settings saved successfully.");
        if (onSettingsChanged) await onSettingsChanged();
      } catch (err) {
        showToast(`Failed to save settings: ${err.message}`);
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = "Save Policy Settings";
      }
    });
  } catch (err) {
    container.innerHTML = `<div class="alert alert-error">Failed to load settings: ${escapeHtml(err.message)}</div>`;
  }
}
