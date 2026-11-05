const HEALTH_POLL_MS = 30_000;
const MAX_HISTORY_MESSAGES = 40;
const MAX_TOOL_ENTRIES = 20;

// When served by FastAPI, same-origin is always correct. Fall back to the dev
// default only if the page is opened from the filesystem (origin === "null").
const defaultBaseUrl =
  window.location.origin && window.location.origin !== "null"
    ? window.location.origin
    : "http://localhost:8000";

function readStored(key, fallback) {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function store(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage unavailable (private mode, quota) */
  }
}

const state = {
  history: [],
  baseUrl: readStored("sentinelApiUrl", defaultBaseUrl),
  provider: readStored("sentinelLlmProvider", "mistral"),
  loading: false,
};

const elements = {
  apiUrl: document.querySelector("#api-url"),
  provider: document.querySelector("#llm-provider"),
  form: document.querySelector("#chat-form"),
  input: document.querySelector("#message-input"),
  messages: document.querySelector("#chat-messages"),
  send: document.querySelector("#send-button"),
  tools: document.querySelector("#tools-list"),
  toolsEmpty: document.querySelector("#tools-empty"),
  error: document.querySelector("#connection-error"),
  clear: document.querySelector("#clear-chat"),
  reconnect: document.querySelector("#save-api-url"),
  chatPanel: document.querySelector(".chat-panel"),
  sidebar: document.querySelector("#left-sidebar"),
  sidebarToggle: document.querySelector("#sidebar-toggle"),
  sidebarBackdrop: document.querySelector("#sidebar-backdrop"),
  inspector: document.querySelector("#right-inspector"),
  inspectorToggle: document.querySelector("#inspector-toggle"),
  inspectorBackdrop: document.querySelector("#inspector-backdrop"),
};

elements.apiUrl.value = state.baseUrl;
elements.provider.value = state.provider;

function setSidebarOpen(open) {
  elements.sidebar.classList.toggle("is-open", open);
  elements.sidebarToggle.setAttribute("aria-expanded", String(open));
  elements.sidebarToggle.setAttribute("aria-label", open ? "Cerrar menú" : "Abrir menú");
  elements.sidebarBackdrop.hidden = !open;
}

elements.sidebarToggle.addEventListener("click", () => setSidebarOpen(!elements.sidebar.classList.contains("is-open")));
elements.sidebarBackdrop.addEventListener("click", () => setSidebarOpen(false));
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    setSidebarOpen(false);
    setInspectorOpen(false);
  }
});

function setInspectorOpen(open) {
  elements.inspector.classList.toggle("is-open", open);
  elements.inspectorToggle.setAttribute("aria-expanded", String(open));
  elements.inspectorToggle.setAttribute("aria-label", open ? "Cerrar actividad" : "Abrir actividad");
  elements.inspectorBackdrop.hidden = !open;
}

elements.inspectorToggle.addEventListener("click", () => setInspectorOpen(!elements.inspector.classList.contains("is-open")));
elements.inspectorBackdrop.addEventListener("click", () => setInspectorOpen(false));

function api(path) {
  return `${state.baseUrl.replace(/\/$/, "")}${path}`;
}

function showError(message = "") {
  elements.error.hidden = !message;
  elements.error.textContent = message;
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// Never inject unsanitized markup: if either CDN script is unavailable, render
// the message as escaped plain text instead of trusting the raw response.
function markdown(text) {
  const source = String(text ?? "");
  if (!window.marked || !window.DOMPurify) {
    return escapeHtml(source).replaceAll("\n", "<br>");
  }
  try {
    return window.DOMPurify.sanitize(window.marked.parse(source));
  } catch {
    return escapeHtml(source).replaceAll("\n", "<br>");
  }
}

function scrollMessages() {
  elements.messages.scrollTo({ top: elements.messages.scrollHeight, behavior: "smooth" });
}

function addMessage(role, text) {
  const article = document.createElement("article");
  article.className = `message ${role}`;

  const label = document.createElement("div");
  label.className = "message-label";
  label.textContent = role === "user" ? "YOU" : "SENTINEL";

  const bubble = document.createElement("div");
  bubble.className = "bubble";
  bubble.innerHTML = markdown(text);

  article.append(label, bubble);
  elements.messages.append(article);
  scrollMessages();
  return article;
}

function setLoading(loading) {
  state.loading = loading;
  elements.send.disabled = loading;
  elements.send.innerHTML = loading ? "Auditing…" : 'Send <span aria-hidden="true">→</span>';
  elements.messages.setAttribute("aria-busy", String(loading));
}

function renderTools(tools) {
  // Deduplicate tool names reported in a single response.
  const names = [...new Set((tools || []).map((tool) => String(tool)))];
  if (!names.length) return;

  elements.toolsEmpty.hidden = true;
  const now = new Date();
  const time = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  names.forEach((name) => {
    const item = document.createElement("li");

    const label = document.createElement("span");
    label.textContent = name.replaceAll("_", " ");

    const stamp = document.createElement("time");
    stamp.dateTime = now.toISOString();
    stamp.textContent = time;

    item.append(label, stamp);
    elements.tools.prepend(item);
  });

  while (elements.tools.children.length > MAX_TOOL_ENTRIES) {
    elements.tools.lastElementChild.remove();
  }
}

function setBadge(name, online) {
  const badge = document.querySelector(`#${name}-badge`);
  const label = document.querySelector(`#${name}-label`);
  if (!badge || !label) return;
  badge.className = `badge ${online ? "online" : "offline"}`;
  label.textContent = online ? "Ready" : "Unavailable";
}

let healthInFlight = false;

async function checkHealth() {
  if (healthInFlight) return;
  healthInFlight = true;
  try {
    const response = await fetch(api("/health"));
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const health = await response.json();
    setBadge("mysql", Boolean(health.mysql_connected));
    setBadge("spacy", Boolean(health.spacy_loaded));
    setBadge("mistral", Boolean(health.mistral_ready));
    setBadge("gemini", Boolean(health.gemini_ready));
    showError(health.status === "ok" ? "" : "One or more backend services need configuration.");
  } catch (error) {
    ["mysql", "spacy", "mistral", "gemini"].forEach((name) => setBadge(name, false));
    showError(`Cannot reach API at ${state.baseUrl}: ${error.message}`);
  } finally {
    healthInFlight = false;
  }
}

function startHealthPolling() {
  checkHealth();
  window.setInterval(() => {
    if (!document.hidden) checkHealth();
  }, HEALTH_POLL_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) checkHealth();
  });
}

function describeError(response, payload) {
  const detail = payload?.detail;

  if (response.status === 429) {
    const retryAfter = Number(response.headers.get("Retry-After"));
    const wait = Number.isFinite(retryAfter) && retryAfter > 0 ? ` Try again in ${Math.ceil(retryAfter)} seconds.` : "";
    return `Rate limit reached.${wait}`;
  }

  if (response.status === 422 && Array.isArray(detail)) {
    const messages = detail.map((item) => item?.msg || JSON.stringify(item)).filter(Boolean);
    return messages.join("; ") || "The request did not pass validation.";
  }

  if (typeof detail === "string" && detail) return detail;
  if (detail) return JSON.stringify(detail);
  return `HTTP ${response.status}`;
}

async function sendMessage(message = elements.input.value.trim()) {
  if (state.loading || !message) return;

  showError("");
  addMessage("user", message);
  elements.input.value = "";
  setLoading(true);

  const loading = addMessage("assistant", "_Reviewing your request…_");
  loading.classList.add("loading");

  try {
    const response = await fetch(api("/chat"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message,
        // Keep the payload below the backend's max_length=50 validation limit.
        history: state.history.slice(-MAX_HISTORY_MESSAGES),
        provider: state.provider,
      }),
    });

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) throw new Error(describeError(response, payload));

    loading.remove();
    addMessage("assistant", payload?.response ?? "");
    state.history = (payload?.history || state.history).slice(-MAX_HISTORY_MESSAGES);
    renderTools(payload?.tools_executed);
  } catch (error) {
    loading.remove();
    const reason =
      error instanceof TypeError
        ? `No connection to ${state.baseUrl}. Check the API URL and that the backend is running.`
        : error.message;
    addMessage("assistant", `**Request failed:** ${reason}`);
  } finally {
    setLoading(false);
    elements.input.focus();
  }
}

elements.form.addEventListener("submit", (event) => {
  event.preventDefault();
  sendMessage();
});

// Enter sends, Shift+Enter inserts a newline. Ignore IME composition.
elements.input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    sendMessage();
  }
});

elements.reconnect.addEventListener("click", () => {
  const value = elements.apiUrl.value.trim() || defaultBaseUrl;
  try {
    new URL(value);
  } catch {
    showError("Enter a valid API base URL, for example http://localhost:8000.");
    return;
  }

  state.baseUrl = value.replace(/\/$/, "");
  store("sentinelApiUrl", state.baseUrl);
  elements.apiUrl.value = state.baseUrl;

  // Context from the previous server would be invalid here.
  state.history = [];
  addMessage("assistant", `Connected to \`${state.baseUrl}\`. Conversation context was cleared.`);
  checkHealth();
});

elements.provider.addEventListener("change", () => {
  state.provider = elements.provider.value;
  state.history = [];
  store("sentinelLlmProvider", state.provider);
  addMessage(
    "assistant",
    `Switched to **${state.provider === "gemini" ? "Google Gemini" : "Mistral AI"}**. Conversation context was cleared.`,
  );
});

elements.clear.addEventListener("click", () => {
  state.history = [];
  elements.messages.innerHTML = "";
  elements.tools.innerHTML = "";
  elements.toolsEmpty.hidden = false;
});

let lastTrailAt = 0;

function movePointerAura(event) {
  const rect = elements.chatPanel.getBoundingClientRect();
  const x = event.clientX - rect.left;
  const y = event.clientY - rect.top;
  elements.chatPanel.style.setProperty("--pointer-x", `${x}px`);
  elements.chatPanel.style.setProperty("--pointer-y", `${y}px`);
  elements.chatPanel.style.setProperty("--aura-opacity", "1");

  const now = performance.now();
  if (now - lastTrailAt < 34) return;
  lastTrailAt = now;
  const trail = document.createElement("span");
  trail.className = "pointer-trail";
  trail.style.left = `${x}px`;
  trail.style.top = `${y}px`;
  elements.chatPanel.append(trail);
  trail.addEventListener("animationend", () => trail.remove(), { once: true });
}

elements.chatPanel.addEventListener("pointermove", movePointerAura);
elements.chatPanel.addEventListener("pointerenter", () => elements.chatPanel.style.setProperty("--aura-opacity", "1"));
elements.chatPanel.addEventListener("pointerleave", () => elements.chatPanel.style.setProperty("--aura-opacity", "0"));

startHealthPolling();
