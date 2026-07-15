/* logparsing.com — small enhancements (no framework) */
(() => {
  "use strict";

  /* ---------- Mobile nav toggle ---------- */
  const navToggle = document.querySelector(".nav-toggle");
  const nav = document.querySelector(".site-nav");
  if (navToggle && nav) {
    navToggle.addEventListener("click", () => {
      const open = nav.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  /* ---------- Copy-to-clipboard for code blocks ---------- */
  document.querySelectorAll("figure.code-block").forEach((fig) => {
    const btn = fig.querySelector(".copy-btn");
    const code = fig.querySelector("pre");
    if (!btn || !code) return;
    btn.addEventListener("click", async () => {
      const text = code.innerText.replace(/\n$/, "");
      try {
        await navigator.clipboard.writeText(text);
      } catch (e) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        try { document.execCommand("copy"); } catch (_) {}
        sel.removeAllRanges();
      }
      const original = btn.textContent;
      btn.textContent = "Copied!";
      btn.classList.add("is-copied");
      setTimeout(() => {
        btn.textContent = original;
        btn.classList.remove("is-copied");
      }, 1600);
    });
  });

  /* ---------- Togglable task-list checkboxes with persistence ---------- */
  const taskKey = "lpc:tasks:" + location.pathname;
  let savedTasks = {};
  try {
    savedTasks = JSON.parse(localStorage.getItem(taskKey) || "{}");
  } catch (_) {
    savedTasks = {};
  }
  let taskIndex = 0;
  document
    .querySelectorAll(".article-body li.task-list-item")
    .forEach((li) => {
      const cb = li.querySelector('input[type="checkbox"]');
      if (!cb) return;
      cb.removeAttribute("disabled");
      const id = "t" + taskIndex++;
      cb.dataset.taskId = id;
      if (savedTasks[id] != null) cb.checked = savedTasks[id];
      const sync = () => {
        li.classList.toggle("is-checked", cb.checked);
        savedTasks[cb.dataset.taskId] = cb.checked;
        try {
          localStorage.setItem(taskKey, JSON.stringify(savedTasks));
        } catch (_) {}
      };
      sync();
      cb.addEventListener("change", sync);
    });

  /* ---------- FAQ accordion transformation ----------
     Find headings that look like FAQ entries and convert the H3/H4 question +
     following sibling content into <details class="faq"> blocks. The h2 that
     introduces "FAQ" / "Frequently Asked Questions" is kept as a section header.
  */
  const article = document.querySelector(".article-body");
  if (article) {
    const headings = Array.from(article.children).filter((el) =>
      /^H[23]$/.test(el.tagName)
    );
    headings.forEach((h, idx) => {
      const text = (h.textContent || "").trim().toLowerCase();
      if (h.tagName === "H2" && /frequently asked|^faq\b|faqs?$/.test(text)) {
        // Collect questions (h3 siblings) until next H2
        let cursor = h.nextElementSibling;
        while (cursor && cursor.tagName !== "H2") {
          if (cursor.tagName === "H3") {
            const details = document.createElement("details");
            details.className = "faq";
            const summary = document.createElement("summary");
            summary.textContent = cursor.textContent;
            details.appendChild(summary);
            const body = document.createElement("div");
            body.className = "faq-body";
            // Move siblings into body until next H3 or H2
            let nxt = cursor.nextElementSibling;
            while (nxt && nxt.tagName !== "H3" && nxt.tagName !== "H2") {
              const tmp = nxt;
              nxt = nxt.nextElementSibling;
              body.appendChild(tmp);
            }
            details.appendChild(body);
            cursor.replaceWith(details);
            cursor = nxt;
          } else {
            cursor = cursor.nextElementSibling;
          }
        }
      }
    });
  }

  /* ---------- Register service worker ---------- */
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker
        .register("/sw.js")
        .catch(() => {});
    });
  }
})();
