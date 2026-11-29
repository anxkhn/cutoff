(function () {
  "use strict";

  window.cutoffSite = true;

  var root = document.documentElement;
  var EASE = "cubic-bezier(0.23, 1, 0.32, 1)";
  var reduceQuery = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

  function reduced() {
    return !!(reduceQuery && reduceQuery.matches);
  }

  function attempt(fn) {
    try {
      fn();
    } catch (e) {
      root.classList.remove("intro");
    }
  }

  /* Hero receipt: lines land, then each probe flips from live to revoked. */
  function receipt() {
    var fig = document.querySelector(".receipt");
    var code = fig && fig.querySelector("pre code");
    if (!code || !code.animate) {
      root.classList.remove("intro");
      return;
    }

    code.innerHTML = code.innerHTML
      .split("\n")
      .map(function (line) {
        return '<span class="ln">' + (line || " ") + "</span>";
      })
      .join("");

    var lines = Array.prototype.slice.call(code.querySelectorAll(".ln"));
    var flips = [];
    code.querySelectorAll(".s").forEach(function (el) {
      if (el.textContent !== "revoked") return;
      var wrap = document.createElement("span");
      var from = document.createElement("span");
      wrap.className = "flip";
      from.className = "flip-from";
      from.setAttribute("aria-hidden", "true");
      from.textContent = "live";
      el.parentNode.insertBefore(wrap, el);
      wrap.appendChild(from);
      wrap.appendChild(el);
      flips.push({ from: from, to: el });
    });

    var running = [];

    function stop() {
      running.forEach(function (a) {
        a.cancel();
      });
      running = [];
    }

    function play(el, frames, delay, duration, easing) {
      running.push(
        el.animate(frames, {
          duration: duration,
          delay: delay,
          easing: easing || EASE,
          fill: "backwards"
        })
      );
    }

    function lineDelay(i) {
      var n = lines.length;
      if (n !== 17) return Math.min(i * 30, 400);
      var table = [0, 60, 110, 160, 200, 235, 265, 290, 310, 330, 330, 330, 330, 330, 330, 330, 720];
      return table[i];
    }

    var flipDelays = [470, 515, 555, 590, 620, 645];

    function full() {
      stop();
      lines.forEach(function (el, i) {
        var lead = i === 0 || i === lines.length - 1;
        play(
          el,
          [
            { opacity: 0, transform: "translateY(" + (lead ? 4 : 3) + "px)" },
            { opacity: 1, transform: "none" }
          ],
          lineDelay(i),
          i === lines.length - 1 ? 240 : 200
        );
      });
      flips.forEach(function (f, i) {
        var d = flipDelays[i] !== undefined ? flipDelays[i] : 470 + i * 30;
        play(
          f.from,
          [
            { opacity: 1, transform: "none" },
            { opacity: 0, transform: "translateY(-3px)" }
          ],
          d,
          160
        );
        play(
          f.to,
          [
            { opacity: 0, transform: "translateY(3px)" },
            { opacity: 1, transform: "none" }
          ],
          d,
          180
        );
      });
    }

    function gentle() {
      stop();
      flips.forEach(function (f) {
        play(f.from, [{ opacity: 1 }, { opacity: 0 }], 450, 150, "ease");
        play(f.to, [{ opacity: 0 }, { opacity: 1 }], 450, 150, "ease");
      });
    }

    var head = fig.querySelector(".receipt-head");
    if (head) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "replay";
      btn.setAttribute("aria-label", "Replay the demo output");
      btn.innerHTML =
        '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2.2 6a3.8 3.8 0 1 0 1.1-2.7"/><path d="M2.4 1.4v2.3h2.3"/></svg>Replay';
      btn.addEventListener("click", function () {
        if (reduced()) gentle();
        else full();
      });
      head.appendChild(btn);
    }

    if (!root.classList.contains("intro")) return;

    function start() {
      full();
      root.classList.remove("intro");
    }

    if (!("IntersectionObserver" in window)) {
      start();
      return;
    }
    var io = new IntersectionObserver(
      function (entries) {
        if (!entries.some(function (e) { return e.isIntersecting; })) return;
        io.disconnect();
        start();
      },
      { rootMargin: "0px 0px -12% 0px" }
    );
    io.observe(fig);
  }

  /* Copy button for the install commands, without the $ prompts. */
  function copy() {
    var pre = document.querySelector(".install-cmd");
    var block = pre && pre.parentNode;
    if (!pre || !block) return;

    var text = pre.textContent
      .split("\n")
      .map(function (l) {
        return l.replace(/^\$ /, "");
      })
      .join("\n");

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.setAttribute("aria-label", "Copy install commands");
    btn.innerHTML = '<span class="label-idle">Copy</span><span class="label-done" aria-hidden="true">Copied</span>';
    var status = document.createElement("span");
    status.className = "sr-only";
    status.setAttribute("aria-live", "polite");
    block.appendChild(btn);
    block.appendChild(status);

    var timer;

    function done(ok) {
      clearTimeout(timer);
      if (ok) {
        btn.setAttribute("data-state", "copied");
        status.textContent = "Install commands copied";
      } else {
        var range = document.createRange();
        range.selectNodeContents(pre.querySelector("code") || pre);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        status.textContent = "Commands selected. Press Control C to copy.";
      }
      timer = setTimeout(function () {
        btn.removeAttribute("data-state");
        status.textContent = "";
      }, 1800);
    }

    function fallback() {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (e) {
        ok = false;
      }
      document.body.removeChild(area);
      btn.focus();
      done(ok);
    }

    btn.addEventListener("click", function () {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(
          function () {
            done(true);
          },
          fallback
        );
      } else {
        fallback();
      }
    });
  }

  /* Wide code blocks and tables: focusable and edge-faded only when they scroll. */
  function overflow() {
    var els = document.querySelectorAll("pre, .table-scroll");

    function check(el) {
      var max = el.scrollWidth - el.clientWidth;
      if (max <= 1) {
        el.removeAttribute("tabindex");
        el.removeAttribute("data-overflow");
        return;
      }
      el.tabIndex = 0;
      var left = el.scrollLeft > 1;
      var right = el.scrollLeft < max - 1;
      var state = left && right ? "both" : left ? "left" : right ? "right" : "";
      if (state) el.setAttribute("data-overflow", state);
      else el.removeAttribute("data-overflow");
    }

    function all() {
      els.forEach(check);
    }

    els.forEach(function (el) {
      el.addEventListener(
        "scroll",
        function () {
          check(el);
        },
        { passive: true }
      );
    });

    if ("ResizeObserver" in window) {
      var ro = new ResizeObserver(function (entries) {
        entries.forEach(function (e) {
          check(e.target);
        });
      });
      els.forEach(function (el) {
        ro.observe(el);
      });
    } else {
      window.addEventListener("resize", all);
    }
    all();
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(all);
  }

  /* Mobile section menu: close on choice, Escape or a tap outside. */
  function menu() {
    var details = document.querySelector(".nav-menu");
    if (!details) return;
    var summary = details.querySelector("summary");

    details.addEventListener("click", function (e) {
      if (e.target.closest && e.target.closest("a")) details.open = false;
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && details.open) {
        details.open = false;
        summary.focus();
      }
    });
    document.addEventListener("pointerdown", function (e) {
      if (details.open && !details.contains(e.target)) details.open = false;
    });
  }

  /* Mark the section in view in the header. */
  function current() {
    if (!("IntersectionObserver" in window)) return;
    var links = Array.prototype.slice.call(document.querySelectorAll('.site-header nav a[href^="#"]'));
    var ids = [];
    links.forEach(function (a) {
      var id = a.getAttribute("href").slice(1);
      if (id !== "top" && ids.indexOf(id) < 0 && document.getElementById(id)) ids.push(id);
    });
    var sections = ids.map(function (id) {
      return document.getElementById(id);
    });
    var visible = {};

    function update() {
      var active = "";
      for (var i = 0; i < ids.length; i++) {
        if (visible[ids[i]]) {
          active = ids[i];
          break;
        }
      }
      links.forEach(function (a) {
        if (active && a.getAttribute("href") === "#" + active) a.setAttribute("aria-current", "location");
        else a.removeAttribute("aria-current");
      });
    }

    var io = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (e) {
          visible[e.target.id] = e.isIntersecting;
        });
        update();
      },
      { rootMargin: "-35% 0px -60% 0px" }
    );
    sections.forEach(function (s) {
      io.observe(s);
    });
  }

  function init() {
    attempt(receipt);
    attempt(copy);
    attempt(overflow);
    attempt(menu);
    attempt(current);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
