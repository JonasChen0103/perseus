// The entry point: sets the fixed words of the page, wires the controls, and opens the start page or the run
// that the address asks for.
//
// Everything that comes from a sample or from the model is untrusted. It reaches the page only as text nodes: el()
// sets textContent, and nothing in the viewer assigns innerHTML.
import { drawMap } from "./bytemap.js";
import { $, choose, el } from "./dom.js";
import { draw, resetView } from "./events.js";
import { home, refresh, renderHome } from "./home.js";
import { renderReport } from "./report.js";
import { clear, replay } from "./run.js";
import { S } from "./state.js";
import { paintTop } from "./topbar.js";
import { select } from "./trace.js";
import { lang, t, useLang } from "./words.js";

// ---- language

// The words that stand in the markup: every element with a data-t attribute shows the word of that key.
function applyStatic() {
  document.documentElement.lang = lang === "zh" ? "zh-Hant" : "en";
  document.querySelectorAll("[data-t]").forEach((e) => {
    e.textContent = t(e.dataset.t);
  });
}

function setLang(next) {
  useLang(next);
  applyStatic();
  if (S.showingRun) {
    // rebuild the run on screen from its events, in the new language
    const sel = S.sel;
    const follow = S.follow;
    const live = S.live;
    resetView();
    S.follow = false;
    for (const ev of S.events) draw(ev);
    S.live = live;
    S.follow = follow;
    if (sel >= 0 && S.items[sel]) select(sel);
  } else {
    renderReport();
    if (S.homeState) renderHome(S.homeState);
  }
  paintTop();
  drawMap();
}

$("lang").onclick = () => setLang(lang === "zh" ? "en" : "zh");

// ---- the byte map is a canvas: it is drawn again when its size changes and when the typefaces have loaded

window.addEventListener("resize", drawMap);
if (document.fonts) {
  document.fonts.ready.then(drawMap);
  document.fonts.addEventListener("loadingdone", drawMap);
}

// ---- controls

$("latest").onclick = () => {
  S.follow = true;
  select(S.items.length - 1);
  S.items[S.sel].li.scrollIntoView({ block: "nearest" });
};

$("new").onclick = home;

// with ?replay= in the address, load the plain page instead
$("home").onclick = (e) => {
  if (!location.search) {
    e.preventDefault();
    home();
  }
};

$("pause").onclick = () => {
  S.paused = !S.paused;
  paintTop();
};

$("again").onclick = () => {
  if (S.run) replay(S.run).catch(console.error);
};

choose($("rate"), S.rate);
$("rate").onclick = (e) => {
  const b = e.target.closest("button");
  if (b) {
    S.rate = Number(b.value);
    choose($("rate"), S.rate);
  }
};

// the browser's own dialog, which also saves a PDF
$("print").onclick = () => window.print();

// ---- start: the start page, asked for again every five seconds for as long as it is on screen

applyStatic();
clear();
$("trace-empty").hidden = false;
refresh();
setInterval(() => {
  if (!S.showingRun) refresh();
}, 5000);

// A link like /?replay=<run id>&rate=16&lang=en&step=5 opens straight into a recorded run.
const wanted = new URLSearchParams(location.search);
if (wanted.get("lang") === "zh" || wanted.get("lang") === "en") setLang(wanted.get("lang"));
if (wanted.get("replay")) {
  S.rate = Number(wanted.get("rate")) || 4;
  choose($("rate"), S.rate);
  replay(wanted.get("replay"))
    .then(() => {
      // &step=N ends on that step instead of the last one
      const steps = S.items.filter((x) => x.kind === "step");
      const it = steps[Number(wanted.get("step")) - 1];
      if (it) {
        S.follow = false;
        select(S.items.indexOf(it));
        it.li.scrollIntoView({ block: "center" });
      }
    })
    .catch((e) => {
      $("ev").replaceChildren(el("p", "empty", t("err_replay", e.message)));
    });
}
