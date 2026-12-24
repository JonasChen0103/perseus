// What each event of a run changes on the page. A run is a list of events, and applying them in order draws it.
import { drawMap } from "./bytemap.js";
import { $ } from "./dom.js";
import { renderEvidence } from "./evidence.js";
import { renderReport } from "./report.js";
import { num, objs, str, txt } from "./safe.js";
import { S } from "./state.js";
import { paintTop, setStatus } from "./topbar.js";
import { addItem, paintItem, paintStage, select } from "./trace.js";
import { t } from "./words.js";

// Takes one event into the shared state and draws what it changes.
function apply(ev) {
  if (ev.type === "meta") {
    S.showingRun = true;
    $("model").textContent = txt(ev.model);
    $("endpoint").textContent = txt(ev.endpoint);
    // the language the model was asked to write in
    S.lang = ev.lang === "en" ? "en" : "zh";
  } else if (ev.type === "stage") {
    const id = str(ev.id);
    const st = (S.stage[id] = Object.assign(S.stage[id] || { t: ev.t }, {
      status: str(ev.status),
      functions: ev.functions,
      seconds: ev.seconds,
      cached: ev.cached,
      reason: ev.reason,
    }));
    if (typeof ev.detail === "string" && ev.detail) st.text = ev.detail;
    if (id === "ghidra" && ev.status === "done" && ev.functions != null) S.functions = ev.functions;
    paintStage(id);
    if (ev.status === "running") setStatus("stage_" + id, "run");
    else paintTop();
    $("trace-empty").hidden = true;
  } else if (ev.type === "progress") {
    const id = str(ev.id);
    const st = S.stage[id];
    if (st) {
      st.progress = ev;
      paintStage(id);
    }
  } else if (ev.type === "sample") {
    S.sample = ev;
    paintTop();
    if (S.stage.intake) paintStage("intake");
  } else if (ev.type === "bytemap") {
    // drawn again at every step from here on, so it is kept only if it can be drawn
    if (
      typeof ev.cells === "string" &&
      Number.isFinite(ev.total) &&
      Array.isArray(ev.blocks) &&
      ev.blocks.every((b) => b && typeof b.name === "string" && [b.start, b.size, b.off].every(Number.isFinite))
    )
      S.map = ev;
    if (ev.functions != null && S.functions == null) S.functions = ev.functions;
    paintTop();
    drawMap();
  } else if (ev.type === "say") {
    if (num(ev.tok_s)) {
      $("speed").textContent = String(Math.round(ev.tok_s));
      $("speed-seg").hidden = false;
    }
    const said = typeof ev.text === "string" ? ev.text.trim() : "";
    if (said) paintItem(addItem({ kind: "note", text: said, thinking: ev.thinking || "" }, ev.t));
  } else if (ev.type === "tool_call") {
    // the arguments are the model's: any JSON value can be among them
    const at = ev.args && ev.args.addr;
    const addr = typeof at === "string" && /^0x[0-9a-f]+$/i.test(at) ? parseInt(at, 16) : null;
    paintItem(addItem({ kind: "step", name: str(ev.name), args: ev.args, why: ev.why, addr, done: false }, ev.t));
  } else if (ev.type === "tool_result") {
    const name = str(ev.name);
    const it = S.items.findLast((x) => x.kind === "step" && x.name === name && !x.done);
    if (!it) return;
    it.done = true;
    it.ok = ev.ok;
    it.text = txt(ev.text);
    // older runs stored a truncated result, which does not parse
    try {
      const r = ev.ok ? JSON.parse(it.text) : null;
      it.json = r && typeof r === "object" ? r : null;
    } catch (e) {
      it.json = null;
    }
    if (it.name === "extract_config" && it.json && it.json.found && objs(it.json.entries).length) {
      const a = objs(it.json.entries).map((e) => parseInt(str(e.addr), 16));
      S.table = [Math.min(...a), Math.max(...a) + 16];
    }
    if (it.name === "decompile" && it.json && it.addr == null) it.addr = parseInt(str(it.json.function), 16);
    paintItem(it);
    if (S.items[S.sel] === it) renderEvidence(select);
    drawMap();
  } else if (ev.type === "verify") {
    const it = S.items.findLast((x) => x.name === "submit_report");
    if (!it) return;
    it.verify = ev;
    it.done = true;
    it.ok = ev.ok;
    paintItem(it);
    if (S.items[S.sel] === it) renderEvidence(select);
  } else if (ev.type === "report") {
    S.report = ev;
    renderReport();
  } else if (ev.type === "fallback") {
    S.fallback = ev.config || {};
    renderReport();
  } else if (ev.type === "error") {
    paintItem(addItem({ kind: "note", text: txt(ev.text), thinking: "", error: true }, ev.t));
  } else if (ev.type === "done") {
    S.live = false;
    clearInterval(S.clockTimer);
    $("new").hidden = false;
    $("latest").hidden = true;
    setStatus(
      ev.status === "verified" ? "status_verified" : ev.status === "unverified" ? "status_unverified" : "status_failed",
      ev.status === "verified" ? "ok" : "bad",
    );
  }
}

// One event that the page cannot draw must not stop the run: the rest is still shown, and the run still ends.
export function draw(ev) {
  try {
    apply(ev);
  } catch (e) {
    console.error(e);
  }
}

// A new event of the run on screen: kept, so that the run can be drawn again, and drawn.
export function feed(ev) {
  S.events.push(ev);
  draw(ev);
}

// Empties the panes and forgets what was drawn. The events themselves stay, for drawing the run again.
export function resetView() {
  Object.assign(S, {
    preview: null,
    items: [],
    sel: -1,
    follow: true,
    map: null,
    table: null,
    sample: null,
    functions: null,
    stage: Object.create(null),
    report: null,
    fallback: null,
    lang: null,
  });
  $("trace").replaceChildren();
  $("ev").replaceChildren();
  $("ev-cmd").textContent = "";
  $("ev-title").textContent = t("title_evidence");
  $("latest").hidden = true;
  $("speed-seg").hidden = true;
  renderReport();
  drawMap();
}
