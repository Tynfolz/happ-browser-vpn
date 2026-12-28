"use strict";

const els = {
  badge: document.getElementById("stateBadge"),
  toggle: document.getElementById("toggle"),
  switchHint: document.getElementById("switchHint"),
  statusCard: document.getElementById("statusCard"),
  statusTitle: document.getElementById("statusTitle"),
  statusDetail: document.getElementById("statusDetail"),
  retry: document.getElementById("retry"),
  proxyAddr: document.getElementById("proxyAddr"),
  version: document.getElementById("version"),
  webrtcInfo: document.getElementById("webrtcInfo"),
  autoCard: document.getElementById("autoCard"),
  autoToggle: document.getElementById("autoToggle"),
  autoHint: document.getElementById("autoHint"),
  autoCurrent: document.getElementById("autoCurrent"),
  currentSite: document.getElementById("currentSite"),
  addCurrent: document.getElementById("addCurrent"),
  ruleForm: document.getElementById("ruleForm"),
  ruleInput: document.getElementById("ruleInput"),
  ruleAction: document.getElementById("ruleAction"),
  ruleAdd: document.getElementById("ruleAdd"),
  ruleError: document.getElementById("ruleError"),
  ruleList: document.getElementById("ruleList"),
  ruleEmpty: document.getElementById("ruleEmpty"),
};

const state = {
  enabled: false,
  manualEnabled: false,
  autoEnabled: false,
  rules: [],
  site: null,
  decision: { action: "direct", pattern: null, matched: false },
  busy: false,
  ruleBusy: false,
  checking: false,
  ip: null,
  country: null,
  ipDirect: false,
  error: null,
  ruleError: null,
  newRuleAction: "vpn",
  webrtcSupported: true,
};

let checkSeq = 0;
let syncBusy = false;

function send(message) {
  return browser.runtime.sendMessage(message);
}

function normalizeRule(rule) {
  return {
    pattern: String(rule && rule.pattern ? rule.pattern : ""),
    action: rule && rule.action === "direct" ? "direct" : "vpn",
  };
}

function renderRules() {
  const rules = state.rules || [];
  els.ruleList.replaceChildren();
  els.ruleEmpty.classList.toggle("hidden", rules.length > 0);

  for (const rule of rules) {
    const li = document.createElement("li");
    li.className = `rule-item ${rule.action}`;

    const dot = document.createElement("span");
    dot.className = "rule-dot";

    const code = document.createElement("code");
    code.className = "rule-pattern";
    code.textContent = rule.pattern;
    code.title = rule.pattern;

    const tag = document.createElement("button");
    tag.type = "button";
    tag.className = `rule-tag ${rule.action}`;
    tag.dataset.role = "toggle";
    tag.dataset.pattern = rule.pattern;
    tag.textContent = rule.action === "vpn" ? "VPN" : "Напрямую";
    tag.title = rule.action === "vpn" ? "Переключить на «Напрямую»" : "Переключить на «VPN»";
    tag.setAttribute("aria-label", `${rule.pattern}: переключить действие правила`);

    const del = document.createElement("button");
    del.type = "button";
    del.className = "rule-del";
    del.dataset.role = "remove";
    del.dataset.pattern = rule.pattern;
    del.textContent = "×";
    del.title = "Удалить правило";
    del.setAttribute("aria-label", `Удалить правило ${rule.pattern}`);

    li.append(dot, code, tag, del);
    els.ruleList.append(li);
  }
}

function renderAuto() {
  const { autoEnabled, site, decision, busy, ruleBusy } = state;

  els.autoCard.classList.toggle("active", autoEnabled);
  els.autoToggle.classList.toggle("on", autoEnabled);
  els.autoToggle.setAttribute("aria-checked", String(autoEnabled));
  els.autoToggle.disabled = busy;
  els.autoToggle.title = autoEnabled ? "Выключить авто по сайтам" : "Включить авто по сайтам";

  if (busy) {
    els.autoHint.textContent = "Применяем настройки…";
  } else if (!autoEnabled) {
    els.autoHint.textContent = "Включите, чтобы VPN переключался по сайтам";
  } else if (!site) {
    els.autoHint.textContent = "Откройте сайт — VPN переключится по правилам";
  } else {
    const target = decision.action === "vpn" ? "VPN включён" : "напрямую";
    let reason = "";
    if (!decision.matched) {
      reason = "правила нет";
    } else if (decision.pattern === "*") {
      reason = "все сайты";
    } else if (decision.pattern !== site) {
      reason = decision.pattern;
    }
    els.autoHint.textContent = `${site} → ${target}${reason ? ` (${reason})` : ""}`;
  }

  els.autoCurrent.classList.toggle("hidden", !site);
  if (site) {
    els.currentSite.textContent = site;
    els.currentSite.title = site;
    const siteRule = site.replace(/^www\./, "");
    const hasExactRule = (state.rules || []).some((rule) => rule.pattern === site || rule.pattern === siteRule);
    els.addCurrent.classList.toggle("hidden", hasExactRule);
    els.addCurrent.disabled = ruleBusy || busy;
  } else {
    els.currentSite.textContent = "—";
    els.currentSite.removeAttribute("title");
    els.addCurrent.classList.remove("hidden");
  }

  els.ruleAction.value = state.newRuleAction;
  els.ruleAction.disabled = ruleBusy || busy;
  els.ruleInput.disabled = ruleBusy || busy;
  els.ruleAdd.disabled = ruleBusy || busy;

  if (state.ruleError) {
    els.ruleError.textContent = state.ruleError;
    els.ruleError.classList.remove("hidden");
  } else {
    els.ruleError.textContent = "";
    els.ruleError.classList.add("hidden");
  }

  renderRules();
}

function renderStatus() {
  const { enabled, busy, checking, ip, country, error } = state;

  els.statusCard.classList.remove("idle", "checking", "ok", "error");

  if (!enabled) {
    els.statusCard.classList.add("idle");
    els.statusTitle.textContent = "VPN выключен";
    els.statusDetail.textContent =
      state.autoEnabled && state.site
        ? `Сайт ${state.site} идёт напрямую, без VPN.`
        : "Браузер работает напрямую, без VPN.";
    els.retry.classList.add("hidden");
    els.retry.disabled = false;
    return;
  }

  if (checking || busy) {
    els.statusCard.classList.add("checking");
    els.statusTitle.textContent = "Проверяем соединение…";
    els.statusDetail.textContent = "Запрос к сервису проверки IP идёт через Happ.";
    els.retry.classList.add("hidden");
    els.retry.disabled = true;
    return;
  }

  if (error) {
    els.statusCard.classList.add("error");
    els.statusTitle.textContent = "Happ не отвечает";
    els.statusDetail.textContent =
      "Happ не запущен или VPN отключён. Выключите тумблер, если интернета нет.";
    els.retry.classList.remove("hidden");
    els.retry.disabled = false;
    return;
  }

  if (ip && state.ipDirect) {
    // Сайт запретил запросы к сервису проверки IP (CSP), поэтому IP проверен
    // запасным способом и не через VPN — не выдаём его за подтверждение VPN.
    els.statusCard.classList.add("ok");
    els.statusTitle.textContent = "VPN включён";
    els.statusDetail.textContent = country
      ? `IP: ${ip} · ${country} — проверено напрямую (сайт ограничил проверку)`
      : `IP: ${ip} — проверено напрямую (сайт ограничил проверку)`;
    els.retry.classList.remove("hidden");
    els.retry.disabled = false;
    return;
  }

  if (ip) {
    els.statusCard.classList.add("ok");
    els.statusTitle.textContent = "VPN работает";
    els.statusDetail.textContent = country ? `IP: ${ip} · ${country}` : `IP: ${ip}`;
    els.retry.classList.remove("hidden");
    els.retry.disabled = false;
    return;
  }

  // Включено, но проверка ещё не запускалась
  els.statusCard.classList.add("checking");
  els.statusTitle.textContent = "VPN включён";
  els.statusDetail.textContent = "Нажмите ↻, чтобы проверить соединение.";
  els.retry.classList.remove("hidden");
  els.retry.disabled = false;
}

function render() {
  const { enabled, busy, autoEnabled, site } = state;

  // Переключатель и бейдж
  els.toggle.classList.toggle("on", enabled);
  els.toggle.setAttribute("aria-checked", String(enabled));
  els.toggle.disabled = busy;
  els.badge.textContent = autoEnabled ? "АВТО" : enabled ? "ВКЛ" : "ВЫКЛ";
  els.badge.classList.toggle("on", enabled);
  els.badge.classList.toggle("off", !enabled);
  document.body.classList.toggle("is-on", enabled);
  if (!state.webrtcSupported) {
    els.webrtcInfo.textContent = "WebRTC: управляется браузером";
  } else {
    els.webrtcInfo.textContent = enabled
      ? "Защита WebRTC от утечек: вкл."
      : "Защита WebRTC от утечек: выкл.";
  }

  if (busy) {
    els.switchHint.textContent = "Применяем настройки…";
  } else if (autoEnabled) {
    if (!site) {
      els.switchHint.textContent = "Авто: откройте сайт для переключения";
    } else {
      els.switchHint.textContent = `Авто: ${site} → ${enabled ? "VPN включён" : "напрямую"}`;
    }
  } else if (enabled) {
    els.switchHint.textContent = "Трафик браузера идёт через Happ VPN";
  } else {
    els.switchHint.textContent = "Трафик браузера идёт напрямую";
  }

  renderAuto();
  renderStatus();
}

function applyResponse(response) {
  if (!response || !response.ok) {
    throw new Error((response && response.error) || "Не удалось получить состояние");
  }

  const wasEnabled = state.enabled;
  const prevSite = state.site;

  state.enabled = Boolean(response.enabled);
  state.manualEnabled = Boolean(response.manualEnabled);
  state.autoEnabled = Boolean(response.autoEnabled);
  state.rules = Array.isArray(response.autoRules) ? response.autoRules.map(normalizeRule) : [];
  state.site = response.site || null;
  state.decision = response.decision || { action: "direct", pattern: null, matched: false };
  state.webrtcSupported = response.webrtcSupported !== false;

  if (els.proxyAddr && response.host && response.port) {
    els.proxyAddr.textContent = `${response.host}:${response.port}`;
  }

  if (!wasEnabled && state.enabled) {
    state.checking = true;
    state.ip = null;
    state.country = null;
    state.error = null;
    render();
    runCheck();
    return;
  }

  if (wasEnabled && !state.enabled) {
    checkSeq += 1;
    state.checking = false;
    state.ip = null;
    state.country = null;
    state.error = null;
    render();
    return;
  }

  // Остались включёнными, но перешли на другой VPN-сайт — если была ошибка, пробуем ещё раз.
  if (state.enabled && prevSite !== state.site && state.error) {
    state.error = null;
    state.checking = true;
    state.ip = null;
    state.country = null;
    render();
    runCheck();
    return;
  }

  render();
}

async function syncFromBackground() {
  if (state.busy || state.ruleBusy || syncBusy) {
    return;
  }
  syncBusy = true;
  try {
    const response = await send({ type: "getState" });
    applyResponse(response);
  } catch (_err) {
    // Попап мог закрыться — не страшно.
  } finally {
    syncBusy = false;
  }
}

async function checkConnection() {
  try {
    const response = await send({ type: "checkIp" });
    if (response && response.ok && response.ip) {
      return {
        ip: response.ip,
        country: response.country || "",
        proxied: response.proxied !== false,
      };
    }
    if (response && response.error === "not-web") {
      return { skipped: true };
    }
    return null;
  } catch (_err) {
    return null;
  }
}

async function runCheck() {
  const seq = ++checkSeq;
  state.checking = true;
  state.ip = null;
  state.country = null;
  state.error = null;
  render();

  let result = await checkConnection();

  // Пока шла проверка, пользователь мог выключить VPN или запустить новую проверку.
  if (seq !== checkSeq || !state.enabled) {
    return;
  }

  // Одна повторная попытка: Happ мог как раз переподключаться или менять сервер.
  if (!result) {
    await new Promise((resolve) => setTimeout(resolve, 1500));
    if (seq !== checkSeq || !state.enabled) {
      return;
    }
    result = await checkConnection();
    if (seq !== checkSeq || !state.enabled) {
      return;
    }
  }

  state.checking = false;
  if (result && result.skipped) {
    // На служебных страницах (about:, brave:// и т.п.) проверка IP недоступна.
    state.ip = null;
    state.country = null;
    state.ipDirect = false;
    state.error = null;
  } else if (result) {
    state.ip = result.ip;
    state.country = result.country;
    state.ipDirect = result.proxied === false;
  } else {
    state.ipDirect = false;
    state.error = "no-response";
  }
  render();
}

async function onToggle() {
  if (state.busy) {
    return;
  }

  const next = !state.enabled;

  state.busy = true;
  state.ip = null;
  state.country = null;
  state.error = null;
  state.checking = next;
  render();

  try {
    const response = await send({ type: "setEnabled", enabled: next });
    if (!response || !response.ok) {
      throw new Error((response && response.error) || "Не удалось применить настройки прокси");
    }
    applyResponse(response);
  } catch (err) {
    state.enabled = !next;
    state.error = String((err && err.message) || err);
    state.checking = false;
  } finally {
    state.busy = false;
  }

  render();
}

async function onAutoToggle() {
  if (state.busy) {
    return;
  }

  state.busy = true;
  state.ruleError = null;
  render();

  try {
    const response = await send({ type: "setAutoEnabled", enabled: !state.autoEnabled });
    if (!response || !response.ok) {
      throw new Error((response && response.error) || "Не удалось переключить авто-режим");
    }
    applyResponse(response);
  } catch (err) {
    state.error = String((err && err.message) || err);
  } finally {
    state.busy = false;
  }

  render();
}

function clearRuleError() {
  if (!state.ruleError) {
    return;
  }
  state.ruleError = null;
  els.ruleError.textContent = "";
  els.ruleError.classList.add("hidden");
}

async function addRule(pattern, action, { clearInput = false } = {}) {
  if (state.ruleBusy) {
    return;
  }

  state.ruleBusy = true;
  state.ruleError = null;
  render();

  try {
    const response = await send({ type: "addRule", pattern, action });
    if (!response || !response.ok) {
      throw new Error((response && response.error) || "Не удалось добавить правило");
    }
    if (clearInput) {
      els.ruleInput.value = "";
    }
    applyResponse(response);
  } catch (err) {
    state.ruleError = String((err && err.message) || err);
  } finally {
    state.ruleBusy = false;
    render();
    if (clearInput && !state.ruleError) {
      els.ruleInput.focus();
      els.ruleList.scrollTop = els.ruleList.scrollHeight;
    }
  }
}

async function removeRule(pattern) {
  if (state.ruleBusy) {
    return;
  }

  state.ruleBusy = true;
  state.ruleError = null;
  render();

  try {
    const response = await send({ type: "removeRule", pattern });
    if (!response || !response.ok) {
      throw new Error((response && response.error) || "Не удалось удалить правило");
    }
    applyResponse(response);
  } catch (err) {
    state.ruleError = String((err && err.message) || err);
  } finally {
    state.ruleBusy = false;
    render();
  }
}

async function init() {
  try {
    const manifest = browser.runtime.getManifest();
    if (manifest && manifest.version && els.version) {
      els.version.textContent = `v${manifest.version}`;
    }
  } catch (_err) {
    // не критично
  }

  render();

  try {
    const response = await send({ type: "getState" });
    applyResponse(response);
  } catch (err) {
    state.error = String((err && err.message) || err);
    render();
  }
}

els.toggle.addEventListener("click", onToggle);
els.autoToggle.addEventListener("click", onAutoToggle);
els.retry.addEventListener("click", () => {
  if (state.enabled && !state.checking && !state.busy) {
    runCheck();
  }
});
els.ruleInput.addEventListener("input", clearRuleError);
els.ruleAction.addEventListener("change", () => {
  state.newRuleAction = els.ruleAction.value === "direct" ? "direct" : "vpn";
  clearRuleError();
});
els.ruleForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (state.ruleBusy || state.busy) {
    return;
  }
  addRule(els.ruleInput.value, state.newRuleAction, { clearInput: true });
});
els.addCurrent.addEventListener("click", () => {
  if (!state.site || state.ruleBusy || state.busy) {
    return;
  }
  addRule(state.site, state.newRuleAction);
});
els.ruleList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-role]");
  if (!button || state.ruleBusy || state.busy) {
    return;
  }
  const pattern = button.dataset.pattern;
  if (button.dataset.role === "remove") {
    removeRule(pattern);
    return;
  }
  if (button.dataset.role === "toggle") {
    const rule = state.rules.find((item) => item.pattern === pattern);
    if (rule) {
      addRule(pattern, rule.action === "vpn" ? "direct" : "vpn");
    }
  }
});

browser.runtime.onMessage.addListener((message) => {
  if (message && message.type === "stateChanged") {
    syncFromBackground();
  }
});

document.addEventListener("DOMContentLoaded", init);
