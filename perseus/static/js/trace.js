// The trace: the stages of a run and every step the model took, one row each, and which row is selected.
import { drawMap, mapX } from "./bytemap.js";
import { $, el } from "./dom.js";
import { renderEvidence, unusable } from "./evidence.js";
import { cpu, mmss, packer } from "./format.js";
import { arr, num, objs, str, txt } from "./safe.js";
import { S } from "./state.js";
import { L, lang, t } from "./words.js";

// What the row of a stage says under its name: how far it is, why it failed, or what it found.
function stageDetail(id) {
  const st = S.stage[id];
  if (!st) return "";
  // a run recorded in the old format
  if (st.text) return st.text;
  if (st.progress && st.status === "running")
    return st.progress.code ? t("p_" + str(st.progress.code), st.progress.seconds) : txt(st.progress.text);
  if (st.status === "failed" && st.reason) return t("d_" + str(st.reason));
  if (st.status !== "done") return "";
  if (id === "fetch") return t("d_fetch");
  if (id === "intake" && S.sample) return cpu(S.sample) + "，" + packer(S.sample.packer);
  if (id === "ghidra" && st.functions != null)
    return st.cached ? t("d_ghidra_cached", st.functions) : t("d_ghidra", st.functions, st.seconds);
  return "";
}

// Draws the row of a stage, adding it to the trace the first time.
export function paintStage(id) {
  let li = [...document.querySelectorAll("#trace li.stage")].find((x) => x.dataset.id === id);
  const st = S.stage[id];
  if (!li) {
    li = el("li", "stage");
    li.dataset.id = id;
    const b = el("div");
    b.append(el("div", "head"), el("div", "why"));
    li.append(el("span", "t", mmss(st.t)), el("span", "n"), b);
    $("trace").append(li);
  }
  li.className = "stage " + st.status;
  li.querySelector(".head").textContent = t("stage_" + id);
  li.querySelector(".why").textContent = stageDetail(id).replace("，", lang === "zh" ? "，" : ", ");
}

// Adds a row that can be selected: a step, which gets the next number, or a note. paintItem() fills it in.
export function addItem(item, time) {
  const i = S.items.push(item) - 1;
  const li = el("li", "pick " + item.kind);
  const body = el("div");
  item.li = li;
  item.body = body;
  const n = item.kind === "step" ? String(S.items.filter((x) => x.kind === "step").length).padStart(2, "0") : "";
  li.append(el("span", "t", mmss(time)), el("span", "n", n), body);
  li.onclick = () => {
    S.follow = i === S.items.length - 1;
    select(i);
  };
  $("trace").append(li);
  if (S.follow) {
    select(i);
    li.scrollIntoView({ block: "nearest" });
  }
  return item;
}

// One line on what a step's tool returned, as [class, text].
function digest(it) {
  if (!it.done) return ["", t("dg_running")];
  const r = it.json;
  const aside = r && unusable(r) ? (lang === "zh" ? "，" : ", ") + t("not_evidence") : "";
  if (!it.ok) {
    const said = txt(it.text).replace(/^ERROR:\s*/, "");
    return ["bad", said.slice(0, 140)];
  }
  if (!r) return ["", txt(it.text).slice(0, 90)];
  switch (it.name) {
    case "sample_info":
      return ["", t("dg_info", r.machine, r.bits, r.functions)];
    case "extract_config": {
      if (!r.found) return ["bad", t(r.plaintext ? "dg_cfg_plain" : "dg_cfg_none")];
      const creds = r.credential_strings ? t("dg_cfg_creds", arr(r.credential_strings).length) : "";
      return ["", t("dg_cfg", r.key, arr(r.entries).length) + creds];
    }
    case "network_indicators":
      return ["", t("dg_net", arr(r.plaintext_strings).length, arr(r.ipv4_constants_in_code).length)];
    case "list_functions":
      return ["", t("dg_funcs", arr(r.functions).length, r.total)];
    case "decompile":
      return ["", t("dg_decomp", r.function, r.size) + (r.truncated ? t("dg_part") : "") + aside];
    case "strings":
      return ["", t("dg_strings", r.total)];
    case "xrefs":
      return ["", t("dg_xrefs", arr(r.referenced_by_functions).length + arr(r.called_by).length)];
    case "search_code":
      return ["", t("dg_search", arr(r.matches).length)];
    case "read_bytes":
      return ["", t("dg_read", r.length)];
    case "try_decode":
      return ["", t("dg_decode", Math.round(num(r.printable_ratio) * 100), arr(r.decoded_strings).length) + aside];
    case "check_rule": {
      if (!r.compiles) return ["bad", t("dg_rule_bad")];
      if (r.timed_out) return ["bad", t("dg_rule_slow")];
      const wrong = arr(r.false_positives).length;
      if (r.matches_sample && !wrong) return ["good", t("dg_rule_ok", r.clean_files_checked)];
      return ["bad", t(r.matches_sample ? "dg_rule_hit" : "dg_rule_miss") + t("dg_rule_fp", wrong)];
    }
    default:
      return ["", ""];
  }
}

// Fills in the row of a step or a note: what was called and why, what came back, and where in the file it looked.
export function paintItem(it) {
  it.body.replaceChildren();
  if (it.kind === "note") {
    const text = it.error ? t("abort", it.text) : it.text;
    it.body.append(el("div", "head", text.length > 170 ? text.slice(0, 170) + "…" : text));
    it.li.classList.toggle("fail", !!it.error);
    return;
  }
  const head = el("div", "head", L[lang]["tool_" + it.name] || it.name);
  const args = Object.entries(it.args || {})
    .filter(([k]) => k !== "rule")
    .map(([k, v]) => str(v).slice(0, 34))
    .join(" ");
  if (args && it.name !== "submit_report") head.append(el("code", null, args));
  it.body.append(head);
  if (it.why) it.body.append(el("div", "why", it.why));
  if (it.verify) {
    const bad = objs(it.verify.checks).filter((c) => !c.ok).length;
    const n = objs(it.verify.checks).length;
    const text = bad ? t("dg_verify_bad", it.verify.attempt, bad, n) : t("dg_verify_ok", it.verify.attempt, n);
    it.body.append(el("div", "out " + (bad ? "bad" : "good"), text));
  } else if (it.name !== "submit_report") {
    const [cls, text] = digest(it);
    if (text) it.body.append(el("div", "out " + cls, text));
  }
  // where in the file this step looked
  const x = it.addr != null ? mapX(it.addr, 100) : null;
  if (x != null) {
    const loc = el("div", "loc");
    const tick = el("i");
    tick.style.left = x.toFixed(2) + "%";
    loc.append(tick);
    it.body.append(loc);
  }
  it.li.classList.toggle("fail", !!it.done && !it.ok && !it.verify);
}

// Makes row i the selected one, and shows its evidence and its place on the byte map.
export function select(i) {
  if (S.sel >= 0 && S.items[S.sel]) S.items[S.sel].li.classList.remove("sel");
  S.sel = i;
  if (S.items[i]) S.items[i].li.classList.add("sel");
  $("latest").hidden = S.follow || !S.live;
  renderEvidence(select);
  drawMap();
}
