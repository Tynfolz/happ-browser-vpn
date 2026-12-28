"use strict";

// Content script: проверяет внешний IP из контекста открытой страницы.
// В Firefox/Gecko запросы расширения (фон, попап, обычный fetch из
// контент-скрипта) не проходят через browser.proxy.onRequest. Поэтому запрос
// отправляется через fetch самой страницы (wrappedJSObject) — он идёт по тем же
// правилам, что и трафик сайта, и на VPN-сайте попадает в Happ.
// Если CSP сайта запрещает такие запросы, делаем запасной запрос из песочницы
// расширения (он не проксируется) и помечаем результат proxied: false.
(() => {
  if (globalThis.__happVpnIpCheckInstalled) {
    return;
  }
  globalThis.__happVpnIpCheckInstalled = true;

  function withTimeout(promise, timeoutMs) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
      Promise.resolve(promise).then(
        (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        (err) => {
          clearTimeout(timer);
          reject(err);
        }
      );
    });
  }

  async function fetchJsonFromPage(url, timeoutMs) {
    const page = window.wrappedJSObject;
    if (!page || typeof page.fetch !== "function") {
      throw new Error("fetch страницы недоступен");
    }
    const response = await withTimeout(page.fetch(url), timeoutMs);
    if (!response || !response.ok) {
      throw new Error(`HTTP ${response ? response.status : "?"}`);
    }
    return await withTimeout(response.json(), timeoutMs);
  }

  async function fetchJsonFromSandbox(url, timeoutMs) {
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

  function makeChecks(fetchJson) {
    return [
      async () => {
        const data = await fetchJson(`https://ipwho.is/?lang=ru&t=${Date.now()}`, 6000);
        if (!data || data.success === false || !data.ip) {
          throw new Error("ipwho.is: нет данных");
        }
        return { ip: data.ip, country: data.country || "" };
      },
      async () => {
        const data = await fetchJson(`https://api.ipify.org?format=json&t=${Date.now()}`, 6000);
        if (!data || !data.ip) {
          throw new Error("ipify: нет данных");
        }
        return { ip: data.ip, country: "" };
      },
    ];
  }

  async function runChecks(fetchJson) {
    const tasks = makeChecks(fetchJson).map((task) => task());
    try {
      return await Promise.any(tasks);
    } catch (_err) {
      return null;
    }
  }

  async function checkConnection() {
    const viaPage = await runChecks(fetchJsonFromPage);
    if (viaPage) {
      return { ip: viaPage.ip, country: viaPage.country || "", proxied: true };
    }
    const viaSandbox = await runChecks(fetchJsonFromSandbox);
    if (viaSandbox) {
      return { ip: viaSandbox.ip, country: viaSandbox.country || "", proxied: false };
    }
    return null;
  }

  browser.runtime.onMessage.addListener((message) => {
    if (!message || message.type !== "checkIp") {
      return undefined;
    }
    return checkConnection();
  });
})();
