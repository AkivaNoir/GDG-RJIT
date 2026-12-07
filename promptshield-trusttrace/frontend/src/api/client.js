/**
 * REST API client for PromptShield: TrustTrace backend communication.
 */

async function request(path, options = {}) {
  const config = {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  };
  const res = await fetch(path, config);
  let data = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    const message = (data && data.error) || `Request failed (${res.status})`;
    throw new Error(message);
  }
  return data;
}

export const api = {
  health: () => request("/api/health"),
  overview: () => request("/api/overview"),
  rules: () => request("/api/rules"),
  analyze: (payload) =>
    request("/api/analyze", { method: "POST", body: JSON.stringify(payload) }),
  listTraces: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.decision) qs.set("decision", params.decision);
    if (params.source) qs.set("source", params.source);
    if (params.search) qs.set("search", params.search);
    if (params.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request(`/api/traces${suffix}`);
  },
  getTrace: (id) => request(`/api/traces/${encodeURIComponent(id)}`),
  clearTraces: () => request("/api/traces", { method: "DELETE" }),
  searchWeb: (query, limit = 8) =>
    request("/api/search", { method: "POST", body: JSON.stringify({ query, limit }) }),
  analyzeUrl: (url, userPrompt) =>
    request("/api/search/analyze-url", {
      method: "POST",
      body: JSON.stringify({ url, user_prompt: userPrompt }),
    }),
  analyzeExternalText: (text, sourceLabel, userPrompt) =>
    request("/api/search/analyze-text", {
      method: "POST",
      body: JSON.stringify({ text, source_label: sourceLabel, user_prompt: userPrompt }),
    }),
  getRedTeam: () => request("/api/redteam"),
  runAllRedTeam: () => request("/api/redteam/run", { method: "POST", body: "{}" }),
  runSingleRedTeam: (testId) =>
    request(`/api/redteam/run/${encodeURIComponent(testId)}`, { method: "POST", body: "{}" }),
  resetRedTeam: () => request("/api/redteam/reset", { method: "POST", body: "{}" }),
  getBenchmark: () => request("/api/benchmark"),
  getSettings: () => request("/api/settings"),
  updateSettings: (settings) =>
    request("/api/settings", { method: "PUT", body: JSON.stringify(settings) }),
};
