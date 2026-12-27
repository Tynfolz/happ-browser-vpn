"use strict";

// Happ VPN для браузера — service worker.
// Ручной режим: весь трафик браузера идёт через локальный SOCKS5-прокси Happ
// (127.0.0.1:10808) или принудительно напрямую.
// Авто-режим: VPN включается/выключается в зависимости от активного сайта и правил.

const PROXY = {
  host: "127.0.0.1",
  port: 10808,
};

const BYPASS = ["localhost", "127.0.0.1", "[::1]"];
const MAX_RULES = 200;

let refreshChain = Promise.resolve();
let lastAppliedSignature = null;
let lastSnapshot = null;
let autoTimer = null;
// Активная навигация в главном фрейме: {(tabId): {host, ts}}.
// Нужна, чтобы переключить PAC на «весь трафик через VPN» ещё до загрузки
// страницы VPN-сайта — иначе подресурсы (картинки, CDN) успели бы пойти напрямую.
const pendingNavs = new Map();
const PENDING_NAV_TTL = 8000;

function proxyValue() {
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: {
        scheme: "socks5",
        host: PROXY.host,
        port: PROXY.port,
      },
      bypassList: BYPASS,
    },
  };
}

function directValue() {
  return { mode: "direct" };
}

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

/* ---------- PAC-скрипт для авто-режима ---------- */

function buildPac(routeAll, rules) {
  const proxy = `SOCKS5 ${PROXY.host}:${PROXY.port}`;
  const rulesJson = JSON.stringify(rules.map((rule) => ({ p: rule.pattern, a: rule.action })));
  return [
    "function FindProxyForURL(url, host) {",
    "  host = String(host || '').toLowerCase();",
    "  if (host.charAt(host.length - 1) === '.') host = host.slice(0, -1);",
    "  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]') return 'DIRECT';",
    `  if (${routeAll ? "true" : "false"}) return '${proxy}';`,
    `  var rules = ${rulesJson};`,
    "  var best = 0;",
    "  var action = 'direct';",
    "  for (var i = 0; i < rules.length; i++) {",
    "    var p = rules[i].p;",
    "    var rank = 0;",
    "    if (p === '*') {",
    "      rank = 1;",
    "    } else if (p.charAt(0) === '*' && p.charAt(1) === '.') {",
    "      var base = p.slice(2);",
    "      if (host.length > base.length + 1 && host.slice(-(base.length + 1)) === '.' + base) rank = base.length * 10 + 2;",
    "    } else if (host === p) {",
    "      rank = p.length * 10 + 4;",
    "    } else if (host.length > p.length + 1 && host.slice(-(p.length + 1)) === '.' + p) {",
    "      rank = p.length * 10 + 3;",
    "    }",
    "    if (rank > best) { best = rank; action = rules[i].a; }",
    "  }",
    `  return action === 'vpn' ? '${proxy}' : 'DIRECT';`,
    "}",
  ].join("\n");
}

function pacValue(routeAll, rules) {
  return {
    mode: "pac_script",
    pacScript: { data: buildPac(routeAll, rules) },
  };
}

/* ---------- Состояние и применение настроек ---------- */

async function setWebRtcProtection(enabled) {
  try {
    if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({
        value: enabled ? "disable_non_proxied_udp" : "default",
        scope: "regular",
      });
    }
  } catch (err) {
    console.warn("Не удалось изменить политику WebRTC:", err);
  }
}

async function setBadge(enabled, autoEnabled) {
  try {
    await chrome.action.setBadgeBackgroundColor({ color: enabled ? "#1bd96a" : "#3a4a40" });
    if (autoEnabled) {
      await chrome.action.setBadgeText({ text: "AUTO" });
      await chrome.action.setTitle({
        title: enabled ? "Happ VPN: авто — включён на этом сайте" : "Happ VPN: авто — выключен на этом сайте",
      });
    } else {
      await chrome.action.setBadgeText({ text: enabled ? "ON" : "" });
      await chrome.action.setTitle({
        title: enabled ? "Happ VPN: включён в этом браузере" : "Happ VPN: выключен",
      });
    }
  } catch (err) {
    console.warn("Не удалось обновить значок:", err);
  }
}

async function getSettings() {
  const stored = await chrome.storage.local.get({
    enabled: false,
    autoEnabled: false,
    autoRules: [],
  });
  return {
    manualEnabled: Boolean(stored.enabled),
    autoEnabled: Boolean(stored.autoEnabled),
    autoRules: sanitizeRules(stored.autoRules),
  };
}

async function getActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (tabs && tabs[0]) {
      return tabs[0];
    }
  } catch (_err) {
    // пробуем запасной вариант ниже
  }
  try {
    const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
    if (win && win.id != null) {
      const tabs = await chrome.tabs.query({ active: true, windowId: win.id });
      if (tabs && tabs[0]) {
        return tabs[0];
      }
    }
  } catch (_err) {
    // нет доступного окна
  }
  return null;
}

function hostFromUrlString(urlString) {
  if (!urlString) {
    return null;
  }
  try {
    const url = new URL(urlString);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    return normalizeHost(url.hostname);
  } catch (_err) {
    return null;
  }
}

function siteFromTab(tab) {
  return tab ? hostFromUrlString(tab.url) : null;
}

function getPendingNav(tabId) {
  if (tabId == null) {
    return null;
  }
  const pending = pendingNavs.get(tabId);
  if (!pending) {
    return null;
  }
  if (Date.now() - pending.ts > PENDING_NAV_TTL) {
    pendingNavs.delete(tabId);
    return null;
  }
  return pending;
}

async function computeState() {
  const settings = await getSettings();
  const tab = await getActiveTab();
  const tabSite = siteFromTab(tab);
  const pending = tab ? getPendingNav(tab.id) : null;
  // Если в активной вкладке уже началась навигация на другой сайт, решаем по её URL.
  const site = pending ? pending.host : tabSite;
  const decision = evaluateRules(site, settings.autoRules);
  const enabled = settings.autoEnabled ? decision.action === "vpn" : settings.manualEnabled;
  return {
    settings,
    tabId: tab ? tab.id : null,
    site,
    tabSite,
    pending: Boolean(pending),
    decision,
    enabled,
  };
}

function signatureFor(computed) {
  const { settings, enabled } = computed;
  if (!settings.autoEnabled) {
    return `manual:${enabled ? "on" : "off"}`;
  }
  return `auto:${enabled ? "vpn" : "direct"}:${JSON.stringify(settings.autoRules)}`;
}

async function applyComputed(computed, force) {
  const signature = signatureFor(computed);
  if (!force && signature === lastAppliedSignature) {
    return computed;
  }

  const { settings, enabled, decision } = computed;
  let value;
  if (settings.autoEnabled) {
    // Если активный сайт должен идти через VPN — заворачиваем весь трафик,
    // иначе PAC сам решает по домену каждого запроса (это закрывает гонку
    // при переходе на VPN-сайт с прямого сайта).
    const routeAll = decision.action === "vpn" && decision.matched;
    value = pacValue(routeAll, settings.autoRules);
  } else {
    value = enabled ? proxyValue() : directValue();
  }

  await chrome.proxy.settings.set({ value, scope: "regular" });
  await setWebRtcProtection(enabled);
  await setBadge(enabled, settings.autoEnabled);
  lastAppliedSignature = signature;
  return computed;
}

function broadcastState() {
  try {
    chrome.runtime.sendMessage({ type: "stateChanged" }, () => {
      // Нет открытого попапа — это нормально.
      void chrome.runtime.lastError;
    });
  } catch (_err) {
    // игнорируем
  }
}

function snapshotFor(computed) {
  const { settings, enabled, site, decision } = computed;
  return JSON.stringify({
    enabled,
    manualEnabled: settings.manualEnabled,
    autoEnabled: settings.autoEnabled,
    rules: settings.autoRules,
    site,
    action: decision.action,
    pattern: decision.pattern,
    matched: decision.matched,
  });
}

async function refreshAuto({ source = "event", force = false } = {}) {
  const computed = await computeState();
  const snapshot = snapshotFor(computed);
  const changed = snapshot !== lastSnapshot;
  await applyComputed(computed, force);
  lastSnapshot = snapshot;
  if (changed && source !== "response") {
    broadcastState();
  }
  return computed;
}

function enqueueRefresh(options) {
  const run = refreshChain.then(
    () => refreshAuto(options),
    () => refreshAuto(options)
  );
  refreshChain = run.catch(() => {});
  return run;
}

function scheduleAutoEval(delay = 25, force = false) {
  if (autoTimer) {
    clearTimeout(autoTimer);
  }
  autoTimer = setTimeout(() => {
    autoTimer = null;
    enqueueRefresh({ source: "event", force }).catch((err) => {
      console.warn("Не удалось обновить состояние VPN:", err);
    });
  }, delay);
}

async function respondWithState(source, force, extra) {
  const computed = await enqueueRefresh({ source, force });
  return {
    ok: true,
    enabled: computed.enabled,
    manualEnabled: computed.settings.manualEnabled,
    autoEnabled: computed.settings.autoEnabled,
    autoRules: computed.settings.autoRules,
    site: computed.site,
    decision: computed.decision,
    host: PROXY.host,
    port: PROXY.port,
    ...(extra || {}),
  };
}

/* ---------- События браузера и сообщения попапа ---------- */

chrome.runtime.onInstalled.addListener(() => {
  enqueueRefresh({ source: "lifecycle", force: true }).catch((err) => console.error("onInstalled:", err));
});

chrome.runtime.onStartup.addListener(() => {
  scheduleAutoEval(200, true);
});

chrome.tabs.onActivated.addListener(() => {
  scheduleAutoEval();
});

chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (tab && !tab.active) {
    return;
  }
  if (changeInfo.url || changeInfo.status === "loading" || changeInfo.status === "complete") {
    scheduleAutoEval();
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  pendingNavs.delete(tabId);
  scheduleAutoEval();
});

chrome.tabs.onReplaced.addListener(() => {
  scheduleAutoEval();
});

chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId !== chrome.windows.WINDOW_ID_NONE) {
    scheduleAutoEval();
  }
});

// Раннее переключение по URL навигации (до запроса главного фрейма и подресурсов).
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  const host = hostFromUrlString(details.url);
  if (!host) {
    pendingNavs.delete(details.tabId);
    return;
  }
  pendingNavs.set(details.tabId, { host, url: details.url, ts: Date.now() });
  scheduleAutoEval(0);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  pendingNavs.delete(details.tabId);
  scheduleAutoEval(0);
});

chrome.webNavigation.onErrorOccurred.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  // Событие ошибки от старой (уже отменённой) навигации не должно сбрасывать
  // новую навигацию, которая началась в этой же вкладке чуть позже.
  const pending = pendingNavs.get(details.tabId);
  if (pending && pending.url === details.url) {
    pendingNavs.delete(details.tabId);
  }
  scheduleAutoEval(0);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  scheduleAutoEval(0);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    if (!message || typeof message.type !== "string") {
      return { ok: false, error: "Неизвестное сообщение" };
    }

    if (message.type === "getState") {
      // Синхронизируем прокси с сохранённым состоянием.
      return respondWithState("response", true);
    }

    if (message.type === "setEnabled") {
      const enabled = Boolean(message.enabled);
      // Ручное переключение — это ручной режим, авто по сайтам выключаем.
      await chrome.storage.local.set({ enabled, autoEnabled: false });
      return respondWithState("mutation", true, { manualOverride: true });
    }

    if (message.type === "setAutoEnabled") {
      const enabled = Boolean(message.enabled);
      await chrome.storage.local.set({ autoEnabled: enabled });
      return respondWithState("mutation", true);
    }

    if (message.type === "addRule") {
      let pattern;
      try {
        pattern = normalizeRulePattern(message.pattern);
      } catch (err) {
        return { ok: false, error: String((err && err.message) || err) };
      }
      const action = message.action === "direct" ? "direct" : message.action === "vpn" ? "vpn" : null;
      if (!action) {
        return { ok: false, error: "Неизвестное действие правила" };
      }

      const settings = await getSettings();
      const rules = settings.autoRules.slice();
      const index = rules.findIndex((rule) => rule.pattern === pattern);
      if (index >= 0) {
        rules[index] = { pattern, action };
      } else {
        if (rules.length >= MAX_RULES) {
          return { ok: false, error: `Слишком много правил (максимум ${MAX_RULES})` };
        }
        rules.push({ pattern, action });
      }
      await chrome.storage.local.set({ autoRules: rules });
      const response = await respondWithState("mutation", true);
      return { ...response, rule: { pattern, action } };
    }

    if (message.type === "removeRule") {
      const settings = await getSettings();
      const pattern = String(message.pattern || "");
      const rules = settings.autoRules.filter((rule) => rule.pattern !== pattern);
      await chrome.storage.local.set({ autoRules: rules });
      return respondWithState("mutation", true);
    }

    return { ok: false, error: "Неизвестное сообщение" };
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: String((err && err.message) || err) }));

  // Возвращаем true, чтобы sendResponse можно было вызвать асинхронно.
  return true;
});
