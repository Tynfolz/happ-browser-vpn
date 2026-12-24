// Happ VPN для браузера — service worker.
// Направляет трафик браузера в локальный SOCKS5-прокси Happ (127.0.0.1:10808)
// или принудительно переводит браузер в прямой режим (мимо системного прокси).

const PROXY = {
  host: "127.0.0.1",
  port: 10808,
};

const BYPASS = ["localhost", "127.0.0.1", "[::1]"];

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

async function setBadge(enabled) {
  try {
    await chrome.action.setBadgeBackgroundColor({ color: enabled ? "#1bd96a" : "#3a4a40" });
    await chrome.action.setBadgeText({ text: enabled ? "ON" : "" });
    await chrome.action.setTitle({
      title: enabled ? "Happ VPN: включён в этом браузере" : "Happ VPN: выключен",
    });
  } catch (err) {
    console.warn("Не удалось обновить значок:", err);
  }
}

async function applyState(enabled) {
  await chrome.proxy.settings.set({
    value: enabled ? proxyValue() : directValue(),
    scope: "regular",
  });
  await setWebRtcProtection(enabled);
  await setBadge(enabled);
}

async function getEnabled() {
  const stored = await chrome.storage.local.get({ enabled: false });
  return Boolean(stored.enabled);
}

// При установке/обновлении/старте браузера возвращаем сохранённое состояние.
chrome.runtime.onInstalled.addListener(() => {
  getEnabled()
    .then(applyState)
    .catch((err) => console.error("onInstalled:", err));
});

chrome.runtime.onStartup.addListener(() => {
  getEnabled()
    .then(applyState)
    .catch((err) => console.error("onStartup:", err));
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    if (!message || typeof message.type !== "string") {
      return { ok: false, error: "Неизвестное сообщение" };
    }

    if (message.type === "getState") {
      const enabled = await getEnabled();
      // На всякий случай синхронизируем настройки прокси с сохранённым состоянием.
      await applyState(enabled);
      return { ok: true, enabled, host: PROXY.host, port: PROXY.port };
    }

    if (message.type === "setEnabled") {
      const enabled = Boolean(message.enabled);
      await applyState(enabled);
      await chrome.storage.local.set({ enabled });
      return { ok: true, enabled };
    }

    return { ok: false, error: "Неизвестное сообщение" };
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: String((err && err.message) || err) }));

  // Возвращаем true, чтобы sendResponse можно было вызвать асинхронно.
  return true;
});
