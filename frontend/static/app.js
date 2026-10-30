const state = { history: [], baseUrl: localStorage.getItem("sentinelApiUrl") || "http://localhost:8000", provider: localStorage.getItem("sentinelLlmProvider") || "mistral" };

const elements = {
  apiUrl: document.querySelector("#api-url"), provider: document.querySelector("#llm-provider"), form: document.querySelector("#chat-form"),
  input: document.querySelector("#message-input"), messages: document.querySelector("#chat-messages"),
  send: document.querySelector("#send-button"), tools: document.querySelector("#tools-list"),
  toolsEmpty: document.querySelector("#tools-empty"), error: document.querySelector("#connection-error"),
};
elements.apiUrl.value = state.baseUrl;
elements.provider.value = state.provider;

function api(path) { return `${state.baseUrl.replace(/\/$/, "")}${path}`; }
function showError(message = "") { elements.error.hidden = !message; elements.error.textContent = message; }
function markdown(text) {
  const raw = window.marked ? window.marked.parse(text) : text.replace(/\n/g, "<br>");
  return window.DOMPurify ? window.DOMPurify.sanitize(raw) : raw;
}
function addMessage(role, text) {
  const article = document.createElement("article"); article.className = `message ${role}`;
  article.innerHTML = `<div class="message-label">${role === "user" ? "YOU" : "SENTINEL"}</div><div class="bubble">${markdown(text)}</div>`;
  elements.messages.append(article); elements.messages.scrollTo({ top: elements.messages.scrollHeight, behavior: "smooth" }); return article;
}
function setLoading(loading) { elements.send.disabled = loading; elements.send.textContent = loading ? "Auditing…" : "Send →"; }
function renderTools(tools) {
  if (!tools?.length) return; elements.toolsEmpty.hidden = true;
  tools.forEach((tool) => { const item = document.createElement("li"); item.textContent = tool.replaceAll("_", " "); elements.tools.prepend(item); });
}
function setBadge(name, online) {
  document.querySelector(`#${name}-badge`).className = `badge ${online ? "online" : "offline"}`;
  document.querySelector(`#${name}-label`).textContent = online ? "Ready" : "Unavailable";
}

async function checkHealth() {
  try {
    const response = await fetch(api("/health")); if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const health = await response.json();
    setBadge("mysql", Boolean(health.mysql_connected)); setBadge("spacy", Boolean(health.spacy_loaded)); setBadge("mistral", Boolean(health.mistral_ready)); setBadge("gemini", Boolean(health.gemini_ready));
    showError(health.status === "ok" ? "" : "One or more backend services need configuration.");
  } catch (error) { ["mysql", "spacy", "mistral", "gemini"].forEach((name) => setBadge(name, false)); showError(`Cannot reach API: ${error.message}`); }
}

async function sendMessage(message = elements.input.value.trim()) {
  if (!message) return; showError(""); addMessage("user", message); elements.input.value = ""; setLoading(true);
  const loading = addMessage("assistant", "_Reviewing your request…_"); loading.classList.add("loading");
  try {
    const response = await fetch(api("/chat"), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ message, history: state.history, provider: state.provider }) });
    const payload = await response.json(); if (!response.ok) throw new Error(payload.detail || `HTTP ${response.status}`);
    loading.remove(); addMessage("assistant", payload.response); state.history = payload.history || state.history; renderTools(payload.tools_executed);
  } catch (error) { loading.remove(); addMessage("assistant", `**Request failed:** ${error.message}`); showError("Chat request could not be completed."); }
  finally { setLoading(false); elements.input.focus(); }
}

elements.form.addEventListener("submit", (event) => { event.preventDefault(); sendMessage(); });
document.querySelectorAll("[data-prompt]").forEach((button) => button.addEventListener("click", () => sendMessage(button.dataset.prompt)));
document.querySelector("#save-api-url").addEventListener("click", () => { state.baseUrl = elements.apiUrl.value.trim() || "http://localhost:8000"; localStorage.setItem("sentinelApiUrl", state.baseUrl); checkHealth(); });
elements.provider.addEventListener("change", () => { state.provider = elements.provider.value; state.history = []; localStorage.setItem("sentinelLlmProvider", state.provider); addMessage("assistant", `Switched to **${state.provider === "gemini" ? "Google Gemini" : "Mistral AI"}**. Conversation context was cleared.`); });
document.querySelector("#clear-chat").addEventListener("click", () => { state.history = []; elements.messages.innerHTML = ""; elements.tools.innerHTML = ""; elements.toolsEmpty.hidden = false; });
checkHealth();
