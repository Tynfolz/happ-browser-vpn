"use strict";

// Happ VPN для браузера (Zen / Firefox).
// Прокси выбирается на каждый запрос через browser.proxy.onRequest:
// - ручной режим: весь трафик браузера идёт через Happ или напрямую;
// - авто по сайтам: запросы сайта из правила «VPN» (включая его подресурсы)
//   идут через Happ, остальные — напрямую. Решение принимается по домену
//   документа (страницы), а не по домену каждого CDN, поэтому сайт работает
//   целиком через VPN и без гонок при первой загрузке.

const PROXY = {
  host: "127.0.0.1",
  port: 10808,
};

const MAX_RULES = 200;
const OWN_ORIGIN = browser.runtime.getURL("");
const BYPASS_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

let settings = {
  manualEnabled: false,
  autoEnabled: false,
  autoRules: [],
};

const decisionCache = new Map();

let lastActiveEnabled = false;
let lastSnapshot = null;
let refreshChain = Promise.resolve();
let refreshTimer = null;
let webRtcSupported = false;
let lastWebRtcValue = null;

let resolveReady;
const ready = new Promise((resolve) => {
  resolveReady = resolve;
});

/* ---------- Нормализация и проверка правил ---------- */

function normalizeHost(host) {
  return String(host || "").trim().toLowerCase().replace(/\.+$/, "");
}

function normalizeRulePattern(raw) {
  let input = String(raw == null ? "" : raw).trim().toLowerCase();
  if (!input) {
    throw new Error("Введите домен, например example.com");
  }
  if (input === "*") {
    return "*";
  }

  // Убираем схему, если вставили полный адрес: https://example.com/path
  input = input.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");

  let wildcard = false;
  if (input.startsWith("*.")) {
    wildcard = true;
    input = input.slice(2);
  } else if (input.includes("*")) {
    throw new Error("Можно использовать только * или *.домен");
  }

  let url;
  try {
    url = new URL(`http://${input}`);
  } catch (_err) {
    throw new Error("Некорректный домен");
  }

  let host = normalizeHost(url.hostname).replace(/^www\./, "");
  if (!host || host.length > 253 || !/^[a-z0-9.-]+$/.test(host)) {
    throw new Error("Некорректный домен");
  }

  const labels = host.split(".");
  if (labels.length < 2) {
    throw new Error("Укажите домен с зоной, например example.com");
  }
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith("-") || label.endsWith("-")) {
      throw new Error("Некорректный домен");
    }
  }

  return wildcard ? `*.${host}` : host;
}

function sanitizeRules(rawRules) {
  if (!Array.isArray(rawRules)) {
    return [];
  }
  const rules = [];
  const seen = new Set();
  for (const item of rawRules) {
    if (!item || typeof item !== "object") {
      continue;
    }
    let pattern;
    try {
      pattern = normalizeRulePattern(item.pattern);
    } catch (_err) {
      continue;
    }
    const action = item.action === "direct" ? "direct" : item.action === "vpn" ? "vpn" : null;
    if (!action || seen.has(pattern)) {
      continue;
    }
    seen.add(pattern);
    rules.push({ pattern, action });
    if (rules.length >= MAX_RULES) {
      break;
    }
  }
  return rules;
}

function ruleRank(host, pattern) {
  if (!host) {
    return 0;
  }
  if (pattern === "*") {
    return 1;
  }
  if (pattern.startsWith("*.")) {
    const base = pattern.slice(2);
    if (host.length > base.length + 1 && host.endsWith(`.${base}`)) {
      return base.length * 10 + 2;
    }
    return 0;
  }
  if (host === pattern) {
    return pattern.length * 10 + 4;
  }
  if (host.length > pattern.length + 1 && host.endsWith(`.${pattern}`)) {
    return pattern.length * 10 + 3;
  }
  return 0;
}

function evaluateRules(host, rules) {
  let best = null;
  let bestRank = 0;
  for (const rule of rules) {
    const rank = ruleRank(host, rule.pattern);
    if (rank > bestRank) {
      best = rule;
      bestRank = rank;
    }
  }
  if (!best) {
    return { action: "direct", pattern: null, matched: false };
  }
  return { action: best.action, pattern: best.pattern, matched: true };
}

function evaluateCached(host) {
  if (!host) {
    return { action: "direct", pattern: null, matched: false };
  }
  if (decisionCache.has(host)) {
    return decisionCache.get(host);
  }
  const decision = evaluateRules(host, settings.autoRules);
  if (decisionCache.size >= 600) {
    decisionCache.clear();
  }
  decisionCache.set(host, decision);
  return decision;
}

/* ---------- Определение прокси для запроса ---------- */

function proxyInfo() {
  return {
    type: "socks",
    host: PROXY.host,
    port: PROXY.port,
    proxyDNS: true,
  };
}

function directInfo() {
  return { type: "direct" };
}

function hostFromUrlString(urlString, allowWebSocket) {
  if (!urlString) {
    return null;
  }
  try {
    const url = new URL(urlString);
    const ok =
      url.protocol === "http:" ||
      url.protocol === "https:" ||
      (allowWebSocket && (url.protocol === "ws:" || url.protocol === "wss:"));
    if (!ok) {
      return null;
    }
    return normalizeHost(url.hostname);
  } catch (_err) {
    return null;
  }
}

function isBypassHost(host) {
  return !host || BYPASS_HOSTS.has(host);
}

function isOwnExtensionRequest(details) {
  const doc = details.documentUrl || details.originUrl || "";
  return typeof doc === "string" && doc.startsWith(OWN_ORIGIN);
}

async function decideRequest(details) {
  const targetHost = hostFromUrlString(details.url, true);
  if (isBypassHost(targetHost)) {
    return directInfo();
  }

  if (!settings.autoEnabled) {
    return settings.manualEnabled ? proxyInfo() : directInfo();
  }

  // Запросы попапа/фона (origin расширения) в Gecko не проксируются
  // собственным onRequest — они идут по состоянию активной вкладки.
  if (isOwnExtensionRequest(details)) {
    return lastActiveEnabled ? proxyInfo() : directInfo();
  }

  let siteHost = null;
  if (details.type === "main_frame") {
    siteHost = targetHost;
  } else {
    if (details.documentUrl) {
      siteHost = hostFromUrlString(details.documentUrl, false);
    }
    if (!siteHost && details.originUrl) {
      siteHost = hostFromUrlString(details.originUrl, false);
    }
    if (!siteHost) {
      siteHost = targetHost;
    }
  }

  if (isBypassHost(siteHost)) {
    return directInfo();
  }

  const decision = evaluateCached(siteHost);
  return decision.action === "vpn" ? proxyInfo() : directInfo();
}

/* ---------- Состояние, значок, WebRTC ---------- */

async function detectWebRtcSupport() {
  try {
    const api =
      browser.privacy &&
      browser.privacy.network &&
      browser.privacy.network.webRTCIPHandlingPolicy;
    if (api && typeof api.get === "function") {
      const result = await api.get({});
      webRtcSupported = Boolean(
        result && result.levelOfControl && result.levelOfControl !== "not_controllable"
      );
      lastWebRtcValue = result ? result.value : null;
    }
  } catch (_err) {
    webRtcSupported = false;
  }
}

async function updateWebRtcProtection(enabled) {
  if (!webRtcSupported) {
    return;
  }
  const value = enabled ? "disable_non_proxied_udp" : "default";
  if (value === lastWebRtcValue) {
    return;
  }
  try {
    await browser.privacy.network.webRTCIPHandlingPolicy.set({ value });
    lastWebRtcValue = value;
  } catch (err) {
    console.warn("Не удалось изменить политику WebRTC:", err);
  }
}

async function updateBadge(enabled) {
  try {
    await browser.browserAction.setBadgeBackgroundColor({
      color: enabled ? "#1bd96a" : "#3a4a40",
    });
    if (settings.autoEnabled) {
      await browser.browserAction.setBadgeText({ text: "AUTO" });
      await browser.browserAction.setTitle({
        title: enabled
          ? "Happ VPN: авто — включён на этом сайте"
          : "Happ VPN: авто — выключен на этом сайте",
      });
    } else {
      await browser.browserAction.setBadgeText({ text: enabled ? "ON" : "" });
      await browser.browserAction.setTitle({
        title: enabled ? "Happ VPN: включён в этом браузере" : "Happ VPN: выключен",
      });
    }
  } catch (err) {
    console.warn("Не удалось обновить значок:", err);
  }
}

async function loadSettings() {
  const stored = await browser.storage.local.get({
    enabled: false,
    autoEnabled: false,
    autoRules: [],
  });
  settings = {
    manualEnabled: Boolean(stored.enabled),
    autoEnabled: Boolean(stored.autoEnabled),
    autoRules: sanitizeRules(stored.autoRules),
  };
  decisionCache.clear();
}

async function getActiveTab() {
  try {
    const tabs = await browser.tabs.query({ active: true, lastFocusedWindow: true });
    if (tabs && tabs[0]) {
      return tabs[0];
    }
  } catch (_err) {
    // пробуем запасной вариант ниже
  }
  try {
    const win = await browser.windows.getLastFocused({ windowTypes: ["normal"] });
    if (win && win.id != null) {
      const tabs = await browser.tabs.query({ active: true, windowId: win.id });
      if (tabs && tabs[0]) {
        return tabs[0];
      }
    }
  } catch (_err) {
    // нет доступного окна
  }
  return null;
}

function siteFromTab(tab) {
  return tab && tab.url ? hostFromUrlString(tab.url, false) : null;
}

function broadcastState() {
  try {
    const result = browser.runtime.sendMessage({ type: "stateChanged" });
    if (result && typeof result.catch === "function") {
      result.catch(() => {});
    }
  } catch (_err) {
    // нет открытого попапа — это нормально
  }
}

async function refreshActiveNow(source) {
  const tab = await getActiveTab();
  const site = siteFromTab(tab);
  const decision = evaluateRules(site, settings.autoRules);
  const enabled = settings.autoEnabled ? decision.action === "vpn" : settings.manualEnabled;

  lastActiveEnabled = enabled;
  await Promise.all([updateBadge(enabled), updateWebRtcProtection(enabled)]);

  const snapshot = JSON.stringify({
    enabled,
    manualEnabled: settings.manualEnabled,
    autoEnabled: settings.autoEnabled,
    rules: settings.autoRules,
    site,
    action: decision.action,
    pattern: decision.pattern,
    matched: decision.matched,
  });
  const changed = snapshot !== lastSnapshot;
  lastSnapshot = snapshot;
  if (changed && source !== "response") {
    broadcastState();
  }

  return {
    tabId: tab ? tab.id : null,
    site,
    decision,
    enabled,
  };
}

function enqueueRefresh(source) {
  const run = refreshChain.then(
    () => refreshActiveNow(source),
    () => refreshActiveNow(source)
  );
  refreshChain = run.catch(() => {});
  return run;
}

function scheduleRefresh(delay = 25) {
  if (refreshTimer) {
    clearTimeout(refreshTimer);
  }
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    ready
      .then(() => enqueueRefresh("event"))
      .catch((err) => console.warn("Не удалось обновить состояние VPN:", err));
  }, delay);
}

async function fetchJson(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { cache: "no-store", signal: controller.signal });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

// Проверка IP выполняется из фоновой страницы расширения. Запрос к сервису
// проверки проходит через browser.proxy.onRequest по тому же маршруту, что и
// трафик активного сайта (VPN или напрямую), и не зависит от CSP сайта.
async function checkIpDirect() {
  const requests = [
    (async () => {
      const data = await fetchJson(`https://ipwho.is/?lang=ru&t=${Date.now()}`, 6000);
      if (!data || data.success === false || !data.ip) {
        throw new Error("ipwho.is: нет данных");
      }
      return { ip: data.ip, country: data.country || "" };
    })(),
    (async () => {
      const data = await fetchJson(`https://api.ipify.org?format=json&t=${Date.now()}`, 6000);
      if (!data || !data.ip) {
        throw new Error("ipify: нет данных");
      }
      return { ip: data.ip, country: "" };
    })(),
  ];

  try {
    const result = await Promise.any(requests);
    return { ok: true, ip: result.ip, country: result.country || "", proxied: true };
  } catch (_err) {
    return { ok: false, error: "no-response" };
  }
}

function buildResponse(state, extra) {
  return {
    ok: true,
    enabled: state.enabled,
    manualEnabled: settings.manualEnabled,
    autoEnabled: settings.autoEnabled,
    autoRules: settings.autoRules.map((rule) => ({ pattern: rule.pattern, action: rule.action })),
    site: state.site,
    decision: state.decision,
    host: PROXY.host,
    port: PROXY.port,
    webrtcSupported: webRtcSupported,
    ...(extra || {}),
  };
}

/* ---------- Сообщения попапа ---------- */

async function handleMessage(message) {
  if (!message || typeof message.type !== "string") {
    return { ok: false, error: "Неизвестное сообщение" };
  }

  if (message.type === "getState") {
    const state = await enqueueRefresh("response");
    return buildResponse(state);
  }

  if (message.type === "checkIp") {
    return checkIpDirect();
  }

  if (message.type === "setEnabled") {
    const enabled = Boolean(message.enabled);
    // Ручное переключение — это ручной режим, авто по сайтам выключаем.
    settings.manualEnabled = enabled;
    settings.autoEnabled = false;
    await browser.storage.local.set({ enabled, autoEnabled: false });
    const state = await enqueueRefresh("mutation");
    return buildResponse(state, { manualOverride: true });
  }

  if (message.type === "setAutoEnabled") {
    const enabled = Boolean(message.enabled);
    settings.autoEnabled = enabled;
    await browser.storage.local.set({ autoEnabled: enabled });
    const state = await enqueueRefresh("mutation");
    return buildResponse(state);
  }

  if (message.type === "addRule") {
    let pattern;
    try {
      pattern = normalizeRulePattern(message.pattern);
    } catch (err) {
      return { ok: false, error: String((err && err.message) || err) };
    }
    const action =
      message.action === "direct" ? "direct" : message.action === "vpn" ? "vpn" : null;
    if (!action) {
      return { ok: false, error: "Неизвестное действие правила" };
    }

    const rules = settings.autoRules.map((rule) => ({ ...rule }));
    const index = rules.findIndex((rule) => rule.pattern === pattern);
    if (index >= 0) {
      rules[index] = { pattern, action };
    } else {
      if (rules.length >= MAX_RULES) {
        return { ok: false, error: `Слишком много правил (максимум ${MAX_RULES})` };
      }
      rules.push({ pattern, action });
    }

    settings.autoRules = rules;
    decisionCache.clear();
    await browser.storage.local.set({ autoRules: rules });
    const state = await enqueueRefresh("mutation");
    return { ...buildResponse(state), rule: { pattern, action } };
  }

  if (message.type === "removeRule") {
    const pattern = String(message.pattern || "");
    const rules = settings.autoRules.filter((rule) => rule.pattern !== pattern);
    settings.autoRules = rules;
    decisionCache.clear();
    await browser.storage.local.set({ autoRules: rules });
    const state = await enqueueRefresh("mutation");
    return buildResponse(state);
  }

  return { ok: false, error: "Неизвестное сообщение" };
}

/* ---------- Слушатели (регистрируются синхронно) ---------- */

browser.proxy.onRequest.addListener(
  async (details) => {
    await ready;
    try {
      return await decideRequest(details);
    } catch (err) {
      console.warn("Ошибка выбора прокси:", err);
      return directInfo();
    }
  },
  { urls: ["<all_urls>"] }
);

browser.proxy.onError.addListener((error) => {
  console.warn("Ошибка прокси:", error);
});

browser.runtime.onMessage.addListener((message) => {
  if (!message || message.type === "stateChanged") {
    return undefined;
  }
  return ready
    .then(() => handleMessage(message))
    .catch((err) => ({ ok: false, error: String((err && err.message) || err) }));
});

browser.tabs.onActivated.addListener(() => {
  scheduleRefresh();
});

browser.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (tab && !tab.active) {
    return;
  }
  if (changeInfo.url || changeInfo.status === "loading" || changeInfo.status === "complete") {
    scheduleRefresh();
  }
});

browser.tabs.onRemoved.addListener(() => {
  scheduleRefresh();
});

if (browser.tabs.onReplaced) {
  browser.tabs.onReplaced.addListener(() => {
    scheduleRefresh();
  });
}

browser.windows.onFocusChanged.addListener((windowId) => {
  if (windowId !== browser.windows.WINDOW_ID_NONE) {
    scheduleRefresh();
  }
});

browser.runtime.onInstalled.addListener(() => {
  ready
    .then(() => enqueueRefresh("lifecycle"))
    .catch((err) => console.warn("onInstalled:", err));
});

browser.runtime.onStartup.addListener(() => {
  ready
    .then(() => enqueueRefresh("lifecycle"))
    .catch((err) => console.warn("onStartup:", err));
});

/* ---------- Инициализация ---------- */

(async () => {
  try {
    await loadSettings();
    await detectWebRtcSupport();
  } catch (err) {
    console.error("Не удалось загрузить настройки:", err);
  }
  resolveReady();
  try {
    await enqueueRefresh("startup");
  } catch (err) {
    console.warn("Не удалось применить состояние при старте:", err);
  }
})();
