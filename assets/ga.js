/* Visit counting for this website (Google Analytics). This file is only on the website: the fastsecrets
   program does not contain it and sends nothing.
   It loads Google's script only on the live site, and not at all when the browser asks not to be tracked
   (Global Privacy Control or Do Not Track) or is driven by automation. */
(function () {
  var ID = "G-4PKKF72BCB";
  var LIVE_HOST = "fastsecrets.abediaz.ai";
  if (location.hostname !== LIVE_HOST) return;
  if (navigator.webdriver === true) return;
  if (navigator.globalPrivacyControl === true) return;
  if (navigator.doNotTrack === "1" || window.doNotTrack === "1") return;

  window.dataLayer = window.dataLayer || [];
  window.gtag = function () { window.dataLayer.push(arguments); };
  window.gtag("js", new Date());
  window.gtag("config", ID);
  var s = document.createElement("script");
  s.async = true;
  s.src = "https://www.googletagmanager.com/gtag/js?id=" + ID;
  document.head.appendChild(s);

  function send(name, params) { try { window.gtag("event", name, params || {}); } catch (e) {} }

  /* Where on the page a click happened: the nearest section, the hero, or the header or footer. */
  function place(el) {
    var sec = el.closest("section[id], .hero, header, footer, nav");
    if (!sec) return location.pathname.split("/")[1] || "page"; /* the docs body has no sections: report "docs" */
    if (sec.id) return sec.id;
    if (sec.classList.contains("hero")) return "hero";
    return sec.tagName.toLowerCase();
  }

  function start() {
    var REPO = "https://github.com/abe238/fastsecrets";
    var BENCH = "https://github.com/abe238/secrets-index";
    var BOARD = "https://secrets-index.abediaz.ai/";
    document.addEventListener("click", function (ev) {
      var t = ev.target;
      if (!t || !t.closest) return;
      /* Copy buttons are added by site.js to every .cmd box. The command is the box's label, or the first
         line of the command, capped at 100 characters (GA keeps no more). Commands hold no secret values. */
      var copy = t.closest(".cmd .copy");
      if (copy) {
        var box = copy.closest(".cmd");
        var label = (box.getAttribute("data-label") || "").replace(/^the /, "");
        var code = box.querySelector("pre");
        var cmd = label || (code ? code.textContent.split("\n")[0] : "");
        send("copy_install", { command: cmd.slice(0, 100), location: place(box) });
        return;
      }
      var a = t.closest("a[href]");
      if (!a) return;
      var href = a.getAttribute("href");
      if (href === REPO || href.indexOf(REPO + "/") === 0) send("repo_click", { location: place(a) });
      else if (href === BENCH || href.indexOf(BENCH + "/") === 0 || href.indexOf(BOARD) === 0) send("benchmark_click", { location: place(a) });
    });

    /* Which sections people reach: each one is reported once per page view. */
    if ("IntersectionObserver" in window) {
      var seen = {};
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (!e.isIntersecting || seen[e.target.id]) return;
          seen[e.target.id] = true;
          send("section_view", { section: e.target.id });
        });
      }, { threshold: 0.3 });
      Array.prototype.forEach.call(document.querySelectorAll("main section[id]"), function (el) { io.observe(el); });
    }

    /* How much of the quickstart recording is watched. The video loops, so each mark is reported once. */
    var v = document.querySelector("#quickstart video");
    if (v) {
      var marks = [25, 50, 75, 100], sent = {};
      v.addEventListener("timeupdate", function () {
        if (!v.duration) return;
        var pct = (v.currentTime / v.duration) * 100;
        marks.forEach(function (m) {
          if (!sent[m] && pct >= (m === 100 ? 98 : m)) { sent[m] = true; send("demo_progress", { percent: String(m) }); }
        });
      });
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
