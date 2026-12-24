// The start page: the samples in quarantine, the past runs, and the isolation checks of the analysis container.
import { api } from "./api.js";
import { drawMap, fingerprint } from "./bytemap.js";
import { $, choose, el, h3, table, tr } from "./dom.js";
import { cpu, mmss, packer, short } from "./format.js";
import { renderReport } from "./report.js";
import { clear, follow, replay } from "./run.js";
import { num, store, str, txt } from "./safe.js";
import { S } from "./state.js";
import { paintTop } from "./topbar.js";
import { lang, t } from "./words.js";

// What the backend last said, as text: the start page is built again only when it changes.
let homeSig = "";

// The language the model is asked to write the report in. Null until picked: then it follows the interface language.
let reportLang = store("perseus.report");

// Puts a message, with what went wrong, in the notice line of the start page.
const say = (key, e) => {
  const n = $("notice");
  if (n) n.textContent = t(key, e && e.message ? e.message : e || "");
};

// Builds the start page from what the backend said: s is the answer of /api/state.
export function renderHome(s) {
  S.homeState = s;
  const ev = $("ev");
  ev.replaceChildren();
  $("ev-title").textContent = t("title_samples");
  $("ev-cmd").textContent = "";

  // middle pane, top: a sample by its SHA256, the report language, and a warning if the isolation checks fail
  const box = el("div", "launch");
  const input = el("input");
  const go = el("button", "btn", t("download"));
  input.type = "text";
  input.maxLength = 64;
  input.spellcheck = false;
  input.placeholder = t(s.abuse_key ? "sha_ph" : "sha_ph_nokey");
  go.disabled = !!s.active || !s.abuse_key;
  go.onclick = () => {
    const v = input.value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(v)) {
      say("bad_sha");
      return;
    }
    start("sha256", v);
  };
  box.append(input, go);
  const notice = el("div");
  notice.id = "notice";
  notice.setAttribute("role", "alert");
  const opts = el("div", "opts");
  const iso = s.isolation;
  const failed = iso ? iso.filter((c) => !c.ok) : [];
  const pick = el("span", "choice");
  const label = el("span", null, t("report_lang"));
  for (const [v, text] of [
    ["zh", "中文"],
    ["en", "English"],
  ]) {
    const b = el("button", null, text);
    b.value = v;
    pick.append(b);
  }
  pick.setAttribute("role", "group");
  pick.setAttribute("aria-label", t("report_lang"));
  choose(pick, reportLang || lang);
  pick.onclick = (e) => {
    const b = e.target.closest("button");
    if (b) {
      reportLang = b.value;
      store("perseus.report", reportLang);
      choose(pick, reportLang);
    }
  };
  label.append(pick);
  opts.append(label);
  if (!iso || failed.length) {
    const names = failed.map((c) => t("iso_" + str(c.check))).join(lang === "zh" ? "、" : ", ");
    opts.append(el("span", failed.length ? "no" : null, !iso ? t("iso_unknown") : t("iso_bad", names)));
  }
  ev.append(box, opts, notice);

  // left pane: past runs, one row each, click to replay
  const sep = lang === "zh" ? "，" : ", ";
  const list = $("trace");
  list.replaceChildren();
  $("trace-empty").hidden = s.runs.length > 0;
  for (const r of s.runs.slice(0, 30)) {
    const state = r.status === "verified" ? "done" : r.status === "running" ? "running" : "failed";
    const li = el("li", "pick run stage " + state);
    const body = el("div");
    const id = txt(r.id);
    const dated = /^\d{8}-\d{6}/.test(id);
    const outcome = t("status_" + str(r.status)) + sep + t("steps_took", r.steps, mmss(r.seconds));
    body.append(
      el("div", "head", short(r.sample || "", 18, 8)),
      el("div", "why", txt(r.model) + sep + (r.lang === "en" ? "English" : "中文")),
      el(
        "div",
        "out" + (r.status === "verified" || r.status === "running" ? "" : " bad"),
        outcome + (dated ? sep + id.slice(4, 6) + "/" + id.slice(6, 8) : ""),
      ),
    );
    li.append(el("span", "t", dated ? id.slice(9, 11) + ":" + id.slice(11, 13) : ""), el("span", "n"), body);
    li.onclick = () => replay(id).catch((e) => say("err_replay", e));
    list.append(li);
  }

  // right pane: what "verified" means, and whether the analysis container is confined as it should be
  renderReport();
  if (iso) {
    const rows = iso.map((c) => {
      const result = t(c.ok ? "pass" : c.unreadable ? "iso_unreadable" : "iso_fail");
      return tr(null, [null, t("iso_" + str(c.check))], [c.ok ? "yes" : "no", result]);
    });
    $("rep").append(h3(t("h_isolation")), table([t("th_check"), t("th_result")], rows));
  }

  // middle pane: the samples in quarantine, one row each, click to analyse
  ev.append(h3(t("h_samples"), t("count", s.samples.length) + sep + t("samples_hint")));
  const heads = [t("th_sample"), t("th_bytes"), t("th_cpu"), t("th_packer"), t("th_size")];
  const rows = s.samples.map((x) => {
    const row = tr(
      "act",
      ["m nw", short(x.name, 14, 8)],
      [null, ""],
      ["d nw", x.machine ? cpu(x) : ""],
      ["d", x.packer == null ? "" : packer(x.packer, true)],
      ["r nw", x.size ? num(x.size).toLocaleString() : ""],
    );
    if (x.thumb) row.children[1].append(fingerprint(x.thumb));
    else row.children[1].append(el("span", "d", x.machine ? t("notyet") : ""));
    row.onclick = () => {
      if (!s.active) start("inbox", x.name);
    };
    // the sample under the pointer shows its name and its bytes at the top of the page
    row.onmouseenter = () => {
      S.preview = x;
      paintTop();
      drawMap();
    };
    row.onmouseleave = () => {
      if (S.preview === x) {
        S.preview = null;
        paintTop();
        drawMap();
      }
    };
    return row;
  });
  ev.append(s.samples.length ? table(heads, rows) : el("p", "empty", t("empty_inbox")));
  paintTop();
}

// Asks the backend what there is. Draws the start page if it is on screen and something changed, and goes over to
// a run that has started, also when another window started it.
export async function refresh() {
  let s;
  try {
    s = await api("/api/state");
  } catch (e) {
    $("ev").replaceChildren(el("p", "empty", t("err_backend", e.message)));
    return;
  }
  if (!S.showingRun) {
    $("model").textContent = s.model || "?";
    $("endpoint").textContent = s.endpoint || "";
    const sig = JSON.stringify(s);
    if (sig !== homeSig) {
      homeSig = sig;
      renderHome(s);
    }
  }
  if (s.active && S.following !== s.active) follow(s.active);
}

// Back to the start page.
export function home() {
  clear();
  S.following = null;
  S.showingRun = false;
  homeSig = "";
  $("new").hidden = true;
  paintTop();
  refresh();
}

// Asks the backend to analyse a sample, from the inbox or by its SHA256, and follows the run it starts.
async function start(source, value) {
  try {
    follow((await api("/api/run", { source, value, lang: reportLang || lang })).run);
  } catch (e) {
    say("err_start", e);
  }
}
