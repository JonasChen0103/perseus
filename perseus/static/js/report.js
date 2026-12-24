// The report pane: the model's report with a verification mark on every item, or what the extractor found on
// its own, and the head that is printed above it on paper.
import { Y_TOKEN, codeBlock } from "./code.js";
import { $, el, h3, kv, table } from "./dom.js";
import { entryRows } from "./evidence.js";
import { cpu, packer, whyText } from "./format.js";
import { arr, num, objs, str, txt } from "./safe.js";
import { S } from "./state.js";
import { L, lang, t } from "./words.js";

// The head of the printed report. The screen does not show it: there the same facts stand above the panes.
function sheet() {
  const d = el("div", "only-print sheet");
  const s = S.sample || {};
  const checks = objs(((S.report || {}).verification || {}).checks);
  // the result on one line: the verdict, and how many of the checks passed
  let result = t("status_failed");
  if (!S.fallback) {
    const verdict = t((S.report.verification || {}).ok ? "status_verified" : "status_unverified");
    const passed = checks.filter((c) => c.ok).length + " / " + checks.length + " " + t("tally").split(/[.。]/)[0];
    result = verdict + (lang === "zh" ? "，" : ", ") + passed;
  }
  d.append(
    el("p", "sheet-title", t("sheet_title")),
    kv([
      [t("th_sample"), s.name],
      ["SHA256", s.sha256],
      [t("k_cpu"), s.machine ? cpu(s) : null],
      [t("k_packer"), s.packer ? packer(s.packer) : null],
      [t("k_size"), s.size != null ? t("n_bytes", num(s.size).toLocaleString()) : null],
      [t("th_model"), $("model").textContent],
      [t("k_run"), S.run],
      [t("th_result"), result],
    ]),
  );
  return d;
}

// Fills the pane from the shared state, and shows the export and print controls when there is something for them.
export function renderReport() {
  const root = $("rep");
  const out = $("stix");
  root.replaceChildren();
  out.hidden = !(S.report && S.run);
  if (S.run) out.href = "/api/stix?run=" + encodeURIComponent(S.run);
  $("print").hidden = !(S.showingRun && (S.report || S.fallback));
  if (S.report || S.fallback) root.append(sheet());

  // no report from the model: what the extractor found
  if (S.fallback) {
    const cfg = S.fallback;
    root.append(el("p", "verdict", t("fb_title")), el("p", "summary", t("fb_text")));
    if (cfg && cfg.found)
      root.append(
        kv([
          [t("k_algo"), cfg.algorithm],
          [t("k_key"), cfg.key],
        ]),
        table([t("th_addr"), t("th_kind"), t("th_text"), t("th_port")], entryRows(cfg.entries)),
      );
    else root.append(el("div", "line", t("fb_none")));
    return;
  }
  if (!S.report) {
    root.append(el("p", "empty", t("report_empty")));
    return;
  }

  const r = S.report.report || {};
  const all = objs((S.report.verification || {}).checks);
  // Each check names the report item it is about, as "field/index". An item that has no check of its own was not
  // checked.
  const placed = new Map(all.filter((c) => typeof c.at === "string").map((c) => [c.at, c]));
  const look = (path) => placed.get(path);
  const mark = (c) => (c && c.ok ? ["yes", t("verified")] : ["no", t("unverified")]);
  // One item of the report: its role, its value, the mark of its check c, and under them the model's reason and
  // the reason the check failed.
  const finding = (role, value, cls, c, why, unchecked) => {
    const d = el("div", "find " + cls);
    const top = el("div", "top");
    const val = el("span", "val");
    const m = unchecked ? ["", ""] : mark(c);
    val.append(el("span", null, value));
    top.append(el("span", "role", role), val, el("span", m[0], m[1]));
    d.append(top);
    const notes = [txt(why), c && !c.ok ? whyText(c) : ""].filter(Boolean);
    if (notes.length) d.append(el("div", "why", notes.join(lang === "zh" ? "。" : ". ")));
    return d;
  };

  // family, confidence and summary
  const verdict = el("p", "verdict", L[lang]["fam_" + str(r.family)] || t("fam_unknown"));
  if (L[lang]["conf_" + str(r.confidence)]) verdict.append(el("small", null, t("conf_" + str(r.confidence))));
  root.append(verdict, el("p", "summary", r.summary || r.summary_zh || ""));
  if (S.lang && S.lang !== lang) root.append(el("p", "aside", t("written_other")));

  // network indicators
  const nets = [];
  for (const [kind, key] of [
    ["c2", "c2"],
    ["scan_receiver", "scan_receiver"],
    ["decoy", "decoy_addresses"],
  ])
    arr(r[key]).forEach((ep, i) => {
      if (!ep || typeof ep !== "object") return;
      const shown = ep.port ? str(ep.address) + ":" + str(ep.port) : ep.address;
      const cls = kind === "decoy" ? "decoy" : "net";
      nets.push(finding(t("role_" + kind), shown, cls, look(key + "/" + i), ep.evidence));
    });
  if (nets.length) root.append(h3(t("h_net")), ...nets);

  // how the config is protected, then the credential strings and the other strings, the unverified ones struck out
  if (r.encryption) root.append(h3(t("h_enc")), el("div", "line", r.encryption));
  for (const [title, kind, key] of [
    ["h_creds_r", "credential", "credential_strings"],
    ["h_strings_r", "string", "notable_strings"],
  ]) {
    const list = arr(r[key]);
    if (!list.length) continue;
    const box = el("div", "creds");
    let bad = 0;
    list.forEach((s, i) => {
      const c = look(key + "/" + i);
      if (c && c.ok) box.append(el("span", null, s));
      else {
        bad++;
        box.append(el("s", null, s));
      }
    });
    root.append(h3(t(title), bad ? t("some_bad", list.length, bad) : t("all_ok", list.length)), box);
  }

  // What was checked of an attack method is that the function it cites exists, and the mark says no more than that.
  if (objs(r.attack_methods).length)
    root.append(
      h3(t("h_attacks")),
      ...arr(r.attack_methods)
        .map((m, i) => {
          if (!m || typeof m !== "object") return null;
          const c = m.function ? look("attack_methods/" + i) : null;
          const row = finding(m.function || "", m.name, "method", c, m.evidence, !m.function);
          if (m.function) row.querySelector(".top").lastChild.textContent = t(c && c.ok ? "fn_ok" : "fn_missing");
          return row;
        })
        .filter(Boolean),
    );

  // ATT&CK techniques. An id listed twice is checked once, where it first stands.
  const firstWith = (id) => arr(r.mitre_attack).findIndex((x) => x && x.id === id);
  if (objs(r.mitre_attack).length)
    root.append(
      h3("MITRE ATT&CK", t("attack_note")),
      ...objs(r.mitre_attack).map((m) => {
        const c = look("mitre_attack/" + firstWith(m.id));
        const row = finding(m.id, m.name || m.id, "method", c, m.evidence);
        row.querySelector(".top").lastChild.textContent = t(c && c.ok ? "valid_id" : "unknown_id");
        return row;
      }),
    );

  // differences from stock Mirai
  if (arr(r.differences_from_stock_mirai).length) {
    const ul = el("ul", "plain");
    for (const d of arr(r.differences_from_stock_mirai)) ul.append(el("li", null, d));
    root.append(h3(t("h_diff")), ul);
  }

  // the detection rule, under what its test said
  if (r.yara_rule) {
    const c = look("yara_rule");
    let tested = t("rule_untested");
    if (c && c.ok) tested = c.clean != null ? t("dg_rule_ok", c.clean) : c.value;
    else if (c) tested = whyText(c);
    root.append(
      h3(t("h_yara")),
      el("div", "line " + (c && c.ok ? "yes" : "no"), tested),
      codeBlock(r.yara_rule, Y_TOKEN),
    );
  }

  // the count of checks that passed, with one cell for each check
  const passed = all.filter((c) => c.ok).length;
  const tally = el("div", "tally");
  const big = el("b", null, String(passed));
  const cells = el("div", "cells");
  big.append(el("i", null, " / " + all.length));
  for (const c of all) cells.append(el("i", c.ok ? null : "no"));
  tally.append(big, cells, el("span", null, t("tally")));
  root.append(tally);
}
