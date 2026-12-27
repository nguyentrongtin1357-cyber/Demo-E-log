/**
 * @file main.js
 * Điểm vào của ứng dụng: kiểm tra kết nối backend SQLite, giữ chế độ Trước/Sau,
 * nạp trạng thái bền vững từ server khi mở trang và điều phối "Làm lại".
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { byId } = ELog.ui.dom;
  const { api } = ELog.ui;

  const MODES = ["before", "after"];

  const app = {
    mode: "after",
    getMode() {
      return this.mode;
    }
  };

  const tabs = [
    ELog.ui.createTab1(app),
    ELog.ui.createTab2(app),
    ELog.ui.createTab3(app),
    ELog.ui.createTab4(app)
  ];

  function applyMode() {
    MODES.forEach((m) => {
      const btn = byId(m === "before" ? "btnModeBefore" : "btnModeAfter");
      const active = m === app.mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    tabs.forEach((tab) => tab.applyMode(app.mode));
  }

  async function loadAll() {
    await Promise.all(tabs.map((tab) => (tab.load ? tab.load() : Promise.resolve())));
  }

  async function resetAll() {
    await tabs[0].reset();
    await tabs[1].reset();
    await tabs[2].reset();
    await tabs[3].reset(true);
  }

  function setMode(mode) {
    app.mode = mode;
    applyMode();
    return loadAll();
  }

  function bindTabs() {
    const buttons = document.querySelectorAll(".tab-btn");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        buttons.forEach((b) => {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        byId(btn.dataset.tab).classList.add("active");
      });
    });
  }

  async function checkHealth() {
    const textEl = byId("serverStatusText");
    const pillEl = byId("serverStatusPill");
    try {
      const res = await api.get("/api/health");
      if (res.ok && res.data.ok) {
        textEl.textContent = "Đã kết nối Backend Node.js + SQLite. Mọi kiểm tra ABAC, TOTP, hash chain và ký HMAC thực thi phía server.";
        pillEl.className = "status-pill allow";
        pillEl.textContent = "Server SQLite OK";
        return true;
      }
    } catch {
      // fallback message below
    }
    textEl.textContent = "Không kết nối được backend. Hãy chạy 'node server/index.js' và mở http://localhost:3000.";
    pillEl.className = "status-pill deny";
    pillEl.textContent = "Mất kết nối API";
    return false;
  }

  async function init() {
    tabs.forEach((tab) => tab.bind());
    bindTabs();
    byId("btnModeBefore").addEventListener("click", () => setMode("before"));
    byId("btnModeAfter").addEventListener("click", () => setMode("after"));
    byId("btnResetAll").addEventListener("click", resetAll);
    applyMode();
    const online = await checkHealth();
    if (online) await loadAll();
  }

  ELog.app = { init, resetAll, setMode, loadAll, state: app };

  init();
})(typeof globalThis !== "undefined" ? globalThis : window);
