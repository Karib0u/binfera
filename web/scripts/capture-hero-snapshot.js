// Captures the landing hero's copy of the WannaCry overview (src/heroSnapshot.ts).
//
// 1. Open https://binfera.io/#demo=wannacry (it has the Starter fingerprint pack; a local build
//    without sigs/family.bxfam shows no family match) in a 1440px-wide window.
// 2. Wait until the overview shows "Analyzed" and the win.wannacryptor banner.
// 3. Paste this file into the browser console. It copies a JSON object to the clipboard:
//    { runs, html }. Put `html` in OVERVIEW_HTML (add src="/mark.png" alt="" to the .mark image)
//    and `runs` in FILE_MAP.runs.
(() => {
  // The page can hold a stale second .app; the one with the family banner is the live overview.
  const live = document.querySelector(".origin-banner")?.closest(".app");
  if (!live) throw new Error("Open the WannaCry demo and wait for the family match first.");
  const app = live.cloneNode(true);
  app.querySelectorAll(".sr-only,.toast-host,footer.statusbar,.fm-readout").forEach((e) => e.remove());
  const keep = new Set(["class", "style", "viewBox", "d", "cx", "cy", "r", "rx", "ry", "x", "y", "x1", "x2", "y1", "y2",
    "width", "height", "points", "fill", "stroke", "stroke-width", "transform", "aria-hidden", "aria-pressed", "aria-current"]);
  app.querySelectorAll("*").forEach((el) => [...el.attributes].forEach((a) => { if (!keep.has(a.name)) el.removeAttribute(a.name); }));
  // The file map's tiles become a run-length list; HeroShot expands it again.
  const grid = app.querySelector(".fm-grid");
  const runs = [];
  for (const b of grid.children) {
    const kind = (b.className.match(/section-(\w+)/) || [])[1];
    const last = runs[runs.length - 1];
    if (last && last[0] === kind && !/\bseg\b/.test(b.className)) last[1]++; else runs.push([kind, 1]);
  }
  grid.innerHTML = "@@FM@@";
  // Below the hero's fade: keep the capability heading and the first two tactics.
  const caps = app.querySelector(".view.caps");
  if (caps) {
    [...caps.querySelectorAll(":scope > section")].slice(2).forEach((s) => s.remove());
    caps.querySelector(".caps-tools")?.remove();
    caps.querySelector(".caps-note")?.remove();
  }
  const html = app.outerHTML.replace(/\s+/g, " ").replace(/> </g, "><");
  const out = JSON.stringify({ runs: runs.map((r) => r.join(":")).join(","), html });
  copy(out); // DevTools console helper
  return `Copied ${out.length} characters.`;
})();
