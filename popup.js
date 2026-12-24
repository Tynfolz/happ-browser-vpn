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
};

const state = {
  enabled: false,
  busy: false,
  checking: false,
  ip: null,
  country: null,
  error: null,
};

let checkSeq = 0;

function send(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      const lastError = chrome.runtime.lastError;
      if (lastError) {
        reject(new Error(lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

function render() {
  const { enabled, busy, checking, ip, country, error } = state;

  // Переключатель и бейдж
  els.toggle.classList.toggle("on", enabled);
  els.toggle.setAttribute("aria-checked", String(enabled));
  els.toggle.disabled = busy;
  els.badge.textContent = enabled ? "ВКЛ" : "ВЫКЛ";
  els.badge.classList.toggle("on", enabled);
  els.badge.classList.toggle("off", !enabled);
  document.body.classList.toggle("is-on", enabled);
  els.webrtcInfo.textContent = enabled
    ? "Защита WebRTC от утечек: вкл."
    : "Защита WebRTC от утечек: выкл.";

  if (busy) {
    els.switchHint.textContent = "Применяем настройки…";
  } else if (enabled) {
    els.switchHint.textContent = "Трафик браузера идёт через Happ VPN";
  } else {
    els.switchHint.textContent = "Трафик браузера идёт напрямую";
  }

  // Статусная карточка
  els.statusCard.classList.remove("idle", "checking", "ok", "error");

  if (!enabled) {
    els.statusCard.classList.add("idle");
    els.statusTitle.textContent = "VPN выключен";
    els.statusDetail.textContent = "Браузер работает напрямую, без VPN.";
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
      "Проверьте, что Happ запущен и VPN подключён. Если нет — выключите тумблер, иначе браузер останется без интернета.";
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

async function checkIpWho() {
  const data = await fetchJson(`https://ipwho.is/?lang=ru&t=${Date.now()}`, 9000);
  if (!data || data.success === false || !data.ip) {
    throw new Error("ipwho.is: нет данных");
  }
  return { ip: data.ip, country: data.country || "" };
}

async function checkIpify() {
  const data = await fetchJson(`https://api.ipify.org?format=json&t=${Date.now()}`, 9000);
  if (!data || !data.ip) {
    throw new Error("ipify: нет данных");
  }
  return { ip: data.ip, country: "" };
}

async function checkConnection() {
  try {
    return await Promise.any([checkIpWho(), checkIpify()]);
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
  if (result) {
    state.ip = result.ip;
    state.country = result.country;
  } else {
    state.error = "no-response";
  }
  render();
}

async function onToggle() {
  if (state.busy) {
    return;
  }

  const next = !state.enabled;
  const seq = ++checkSeq;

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
    state.enabled = next;
  } catch (err) {
    state.enabled = !next;
    state.error = String((err && err.message) || err);
    state.checking = false;
  } finally {
    state.busy = false;
  }

  if (seq !== checkSeq) {
    render();
    return;
  }

  render();

  if (state.enabled) {
    runCheck();
  }
}

async function init() {
  try {
    const manifest = chrome.runtime.getManifest();
    if (manifest && manifest.version && els.version) {
      els.version.textContent = `v${manifest.version}`;
    }
  } catch (_err) {
    // не критично
  }

  try {
    const response = await send({ type: "getState" });
    if (!response || !response.ok) {
      throw new Error((response && response.error) || "Не удалось получить состояние");
    }
    state.enabled = Boolean(response.enabled);
    if (els.proxyAddr && response.host && response.port) {
      els.proxyAddr.textContent = `${response.host}:${response.port}`;
    }
  } catch (err) {
    state.error = String((err && err.message) || err);
  }

  state.checking = state.enabled;
  render();

  if (state.enabled) {
    runCheck();
  }
}

els.toggle.addEventListener("click", onToggle);
els.retry.addEventListener("click", () => {
  if (state.enabled && !state.checking && !state.busy) {
    runCheck();
  }
});

document.addEventListener("DOMContentLoaded", init);
