(() => {
  const INSTALL_COMMANDS = {
    python: "pip install weightforge",
    cli: "curl -fsSL https://raw.githubusercontent.com/santtiag/weightforge/main/scripts/install.sh | sh",
  };

  async function copyText(text, button) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    const label = button.querySelector("span") || button;
    const prev = label.textContent;
    button.classList.add("is-copied");
    label.textContent = "Copied";
    window.setTimeout(() => {
      button.classList.remove("is-copied");
      label.textContent = prev;
    }, 1500);
  }

  // 1. Hero Install Toggle + Copy
  const installCmdEl = document.getElementById("install-cmd");
  const installCopyBtn = document.getElementById("install-copy");
  const switchBtns = document.querySelectorAll(".switch-btn");

  switchBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.install;
      if (!mode || !INSTALL_COMMANDS[mode]) return;
      switchBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", String(active));
      });
      if (installCmdEl) {
        installCmdEl.textContent = INSTALL_COMMANDS[mode];
      }
    });
  });

  if (installCopyBtn && installCmdEl) {
    installCopyBtn.addEventListener("click", () => {
      copyText(installCmdEl.textContent.trim(), installCopyBtn);
    });
  }

  // 2. Quickstart 3-tab Switcher + Snippet Copy
  const qsTabs = document.querySelectorAll(".qs-tab");
  const qsPanels = document.querySelectorAll(".qs-panel");

  qsTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.dataset.tab;
      qsTabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", String(active));
      });
      qsPanels.forEach((panel) => {
        panel.hidden = panel.dataset.panel !== target;
      });
    });
  });

  document.querySelectorAll(".copy-snippet").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.copyTarget;
      const codeEl = targetId ? document.getElementById(targetId) : null;
      if (codeEl) {
        copyText(codeEl.textContent.trim(), btn);
      }
    });
  });

  // 3. Cinema Film Chapter Scrubbers & Play/Pause
  const video = document.getElementById("demo-video");
  const toggleBtn = document.getElementById("video-toggle");
  const chapterBtns = document.querySelectorAll(".chapter-btn");

  if (video) {
    const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) {
      video.pause();
      if (toggleBtn) toggleBtn.textContent = "Play";
    }

    const syncChapter = () => {
      const t = video.currentTime || 0;
      const activeIdx = t < 4.0 ? 0 : t < 8.2 ? 1 : 2;
      chapterBtns.forEach((b, idx) => b.classList.toggle("is-active", idx === activeIdx));
    };

    video.addEventListener("timeupdate", syncChapter);

    chapterBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const seek = Number(btn.dataset.seek || 0);
        video.currentTime = seek;
        video.play().catch(() => {});
        if (toggleBtn) {
          toggleBtn.textContent = "Pause";
          toggleBtn.setAttribute("aria-label", "Pause demo video");
        }
        syncChapter();
      });
    });

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        if (video.paused) {
          video.play().catch(() => {});
          toggleBtn.textContent = "Pause";
          toggleBtn.setAttribute("aria-label", "Pause demo video");
        } else {
          video.pause();
          toggleBtn.textContent = "Play";
          toggleBtn.setAttribute("aria-label", "Play demo video");
        }
      });
    }
  }
})();
