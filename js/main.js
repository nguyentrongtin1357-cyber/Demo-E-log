/**
 * @file main.js
 * Điểm vào của ứng dụng: giữ trạng thái chung (chế độ Trước/Sau), gắn các tab
 * và điều phối "Làm lại". Không chứa luật nghiệp vụ.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { byId } = ELog.ui.dom;

  const MODES = ["before", "after"];

  const app = {
    mode: "before",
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
    tabs.forEach((tab) => tab.applyMode(app.mode));
  }

  async function resetAll() {
    tabs[0].reset();
    tabs[1].reset();
    await tabs[2].reset();
    await tabs[3].reset(true);
  }

  function setMode(mode) {
    app.mode = mode;
    MODES.forEach((m) => {
      const btn = byId(m === "before" ? "btnModeBefore" : "btnModeAfter");
      const active = m === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    applyMode();
    return resetAll();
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

  function init() {
    tabs.forEach((tab) => tab.bind());
    bindTabs();
    byId("btnModeBefore").addEventListener("click", () => setMode("before"));
    byId("btnModeAfter").addEventListener("click", () => setMode("after"));
    byId("btnResetAll").addEventListener("click", resetAll);
    applyMode();
    return resetAll();
  }

  ELog.app = { init, resetAll, setMode, state: app };

  init();
})(typeof globalThis !== "undefined" ? globalThis : window);
