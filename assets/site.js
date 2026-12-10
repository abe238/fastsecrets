// fastsecrets site: copy buttons, install tabs, the version toggle, demo videos that play while in view, bar reveal.
// Everything here is progressive: with JS off every command is visible and selectable,
// every install path is listed, and each video shows its poster (its last frame) with native controls.
(function () {
  "use strict";
  var reduce = false;
  try { reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) {}

  // Copy buttons on every command block. Prompt marks (.p) and comments (.c) are left out of the
  // copied text: zsh, the macOS default shell, does not treat # as a comment at an interactive
  // prompt (interactivecomments is off), so a pasted "cmd # note" would pass "#", "note" to cmd.
  // A line that was only a comment is dropped; genuinely blank lines stay.
  function textOf(pre) {
    if (pre.hasAttribute("data-copy")) return pre.getAttribute("data-copy");
    var clone = pre.cloneNode(true);
    clone.querySelectorAll(".p").forEach(function (n) { n.remove(); });
    var before = clone.textContent.split("\n");
    clone.querySelectorAll(".c").forEach(function (n) { n.remove(); });
    var after = clone.textContent.split("\n");
    var out = [];
    after.forEach(function (line, i) {
      var t = line.replace(/\s+$/, "");
      if (t === "" && before[i] !== undefined && before[i].trim() !== "") return;
      out.push(t);
    });
    return out.join("\n").replace(/\s+$/, "");
  }
  // Text blocks (agent rules, AGENTS.md snippet): one element per line, so a long line that
  // wraps on a phone lines up under its own text, not under the "- ". The exact source text is
  // kept in data-copy first, and the Copy button copies that.
  document.querySelectorAll(".cmd.txt pre code").forEach(function (code) {
    var pre = code.parentNode;
    pre.setAttribute("data-copy", textOf(pre));
    var lines = code.textContent.replace(/\s+$/, "").split("\n");
    var inItem = false;
    code.textContent = "";
    lines.forEach(function (line, i) {
      var s = document.createElement("span");
      var item = /^\s*- /.test(line), blank = line.trim() === "";
      // A hard-wrapped continuation of a "- " item (markdown source): its own indent is dropped
      // on screen and replaced by a hanging indent under the item's text.
      var cont = !item && !blank && inItem && !/^\s*#/.test(line);
      s.className = item ? "ln li" : blank ? "ln blank" : cont ? "ln cont" : "ln";
      inItem = item || (inItem && !blank);
      s.textContent = (cont ? line.replace(/^\s+/, "") : line) + (i < lines.length - 1 ? "\n" : "");
      code.appendChild(s);
    });
  });
  function copyText(t, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(done, function () { fallback(t, done); });
    } else { fallback(t, done); }
  }
  function fallback(t, done) {
    var ta = document.createElement("textarea");
    ta.value = t; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (e) {}
    ta.remove();
  }
  document.querySelectorAll(".cmd").forEach(function (box) {
    var pre = box.querySelector("pre");
    if (!pre) return;
    if (textOf(pre).indexOf("\n") === -1) box.classList.add("one");
    var b = document.createElement("button");
    b.type = "button"; b.className = "copy"; b.textContent = "Copy";
    b.setAttribute("aria-label", box.getAttribute("data-label") ? "Copy " + box.getAttribute("data-label") : "Copy this command");
    b.addEventListener("click", function () {
      copyText(textOf(pre), function () {
        b.textContent = "Copied"; b.setAttribute("data-done", "");
        setTimeout(function () { b.textContent = "Copy"; b.removeAttribute("data-done"); }, 1600);
      });
    });
    if (box.classList.contains("one")) { box.appendChild(b); return; }
    var bar = document.createElement("div");
    bar.className = "cmd-bar";
    var t = document.createElement("span");
    t.textContent = (box.getAttribute("data-label") || "shell").replace(/^the /, "");
    bar.appendChild(t); bar.appendChild(b);
    box.insertBefore(bar, pre);
  });

  // Install tabs (WAI-ARIA tabs pattern, manual arrow-key handling).
  document.querySelectorAll("[data-tabs]").forEach(function (root) {
    var tabs = Array.prototype.slice.call(root.querySelectorAll('[role="tab"]'));
    var panels = tabs.map(function (t) { return document.getElementById(t.getAttribute("aria-controls")); });
    function select(i, focus) {
      tabs.forEach(function (t, j) {
        var on = i === j;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
        panels[j].hidden = !on;
      });
      if (focus) tabs[i].focus();
    }
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { select(i, false); });
      t.addEventListener("keydown", function (e) {
        var k = e.key, n = tabs.length, j = null;
        if (k === "ArrowRight") j = (i + 1) % n;
        else if (k === "ArrowLeft") j = (i - 1 + n) % n;
        else if (k === "Home") j = 0;
        else if (k === "End") j = n - 1;
        if (j !== null) { e.preventDefault(); select(j, true); }
      });
    });
    select(0, false);
  });

  // Version toggle: "1.0.0 (post-quantum)" or "0.6.0". The head script already applied ?v= (which wins)
  // or the stored choice to <html data-v>; no data-v means 1.0.0. Every toggle on the page shows the same state.
  // A click keeps the clicked button where it was on screen, since the views above it change height.
  var html = document.documentElement, VKEY = "fastsecrets-v";
  var vbtns = Array.prototype.slice.call(document.querySelectorAll(".vt button[data-v]"));
  function shownV() { return html.getAttribute("data-v") === "0.6.0" ? "0.6.0" : "1.0.0"; }
  function paintV() { var v = shownV(); vbtns.forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-v") === v ? "true" : "false"); }); }
  vbtns.forEach(function (b) {
    b.addEventListener("click", function () {
      var v = b.getAttribute("data-v");
      if (v !== "0.6.0" && v !== "1.0.0") return;
      var before = b.getBoundingClientRect().top;
      html.setAttribute("data-v", v);
      try { localStorage.setItem(VKEY, v); } catch (e) {}
      try {
        var u = new URL(window.location.href);
        if (u.searchParams.has("v")) { u.searchParams.set("v", v); history.replaceState(history.state, "", u.href); }
      } catch (e) {}
      paintV();
      var moved = b.getBoundingClientRect().top - before;
      if (moved) window.scrollBy({ top: moved, left: 0, behavior: "instant" });
    });
  });
  paintV();
  // A link to a part of the other view (benchmark/#keychain, say) shows that view, unless ?v= chose one.
  // It is not stored: only a click on the toggle is.
  function followHash() {
    var id = (window.location.hash || "").slice(1), el = null;
    try { el = id && document.getElementById(decodeURIComponent(id)); } catch (e) {}
    var box = el && el.closest("[data-version]");
    if (!box || box.getAttribute("data-version") === shownV()) return;
    try { if (new URLSearchParams(window.location.search).get("v")) return; } catch (e) {}
    html.setAttribute("data-v", box.getAttribute("data-version"));
    paintV();
    el.scrollIntoView();
  }
  followHash();
  window.addEventListener("hashchange", followHash);

  // Demo videos: play muted while on screen, with a Pause / Play button in the frame's title bar.
  // Reduced motion: they stay on their poster (the last frame) until Play is pressed.
  var vids = document.querySelectorAll("video[data-autoplay]");
  var vo = "IntersectionObserver" in window ? new IntersectionObserver(function (es) {
    es.forEach(function (e) {
      var v = e.target;
      if (e.isIntersecting && !v._held) { var p = v.play(); if (p && p.catch) p.catch(function () {}); }
      else if (!e.isIntersecting) v.pause();
    });
  }, { threshold: 0.35 }) : null;
  vids.forEach(function (v) {
    v.muted = true;
    v.removeAttribute("controls"); // the title-bar button replaces them when JS runs
    v._held = reduce || !vo;
    var bar = v.closest(".term-frame") && v.closest(".term-frame").querySelector(".term-bar");
    if (bar) {
      var b = document.createElement("button");
      b.type = "button"; b.className = "vbtn";
      var label = (bar.textContent || "demo").trim();
      var sync = function () { b.textContent = v._held ? "Play" : "Pause"; b.setAttribute("aria-label", (v._held ? "Play" : "Pause") + " the " + label + " recording"); };
      b.addEventListener("click", function () {
        v._held = !v._held;
        if (v._held) v.pause(); else { v.preload = "auto"; var p = v.play(); if (p && p.catch) p.catch(function () {}); }
        sync();
      });
      sync(); bar.removeAttribute("aria-hidden"); bar.appendChild(b);
      bar.querySelectorAll("i,span").forEach(function (n) { n.setAttribute("aria-hidden", "true"); });
    }
    if (vo) vo.observe(v);
  });

  // Diagram links open the full-size image in the color scheme the page shows.
  var dark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function diagramLinks() {
    document.querySelectorAll(".diagram a[href*='-light@2x.'], .diagram a[href*='-dark@2x.']").forEach(function (a) {
      var h = a.getAttribute("href");
      a.setAttribute("href", dark && dark.matches ? h.replace("-light@2x.", "-dark@2x.") : h.replace("-dark@2x.", "-light@2x."));
    });
  }
  diagramLinks();
  if (dark && dark.addEventListener) dark.addEventListener("change", diagramLinks);

  // Bars grow once when they scroll into view. They are fully drawn without this.
  if (!reduce && "IntersectionObserver" in window) {
    var ro = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add("in"); ro.unobserve(e.target); } });
    }, { threshold: 0.4 });
    document.querySelectorAll(".ruler").forEach(function (r) { ro.observe(r); });
  }
})();
