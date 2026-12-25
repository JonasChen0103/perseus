// The evidence pane: what the tool of the selected step actually returned, or what the model said.
import { C_TOKEN, Y_TOKEN, codeBlock, hexBlock } from "./code.js";
import { $, el, h3, kv, table, tr } from "./dom.js";
import { checkKind, kindText, packer, whyText } from "./format.js";
import { LINE } from "./palette.js";
import { arr, num, objs, str, txt } from "./safe.js";
import { S } from "./state.js";
import { lang, t } from "./words.js";

// A result the report may not cite: the worker marked it not_evidence, or it is a decoding with a key other than
// the sample's own.
export const unusable = (r) => !!r.not_evidence || r.key_confirmed === false;

// What a click on a row that names a function does: it selects the step that decompiled that function, if there
// is one. Selecting belongs to the trace, which imports this module, so select() is handed in.
const jump = (addr, select) => {
  const i = S.items.findIndex((x) => x.name === "decompile" && x.json && x.json.function === addr);
  if (i < 0) return null;
  return () => {
    S.follow = false;
    select(i);
  };
};

// The rows of a decoded config table. The report pane shows the same table when the model handed in no report.
export const entryRows = (list) =>
  objs(list).map((e) =>
    tr(null, ["a", e.addr], ["d", t("kind_" + str(e.kind))], ["m", e.text], ["r", e.port != null ? str(e.port) : ""]),
  );

// Fills the pane for the selected row. select is the trace's function of that name, for the rows that lead on to
// another step.
export function renderEvidence(select) {
  const ev = $("ev");
  const it = S.items[S.sel];
  if (!it) return;
  ev.replaceChildren();
  ev.scrollTop = 0;
  if (it.kind === "note") {
    $("ev-title").textContent = t("title_note");
    $("ev-cmd").textContent = "";
    ev.append(el("div", "say", it.error ? t("abort", it.text) : it.text));
    if (it.thinking) ev.append(h3(t("h_think"), t("think_note")), el("div", "think", it.thinking));
    return;
  }
  const args = Object.entries(it.args || {})
    .filter(([k]) => k !== "rule")
    .map(([k, v]) => k + "=" + str(v).slice(0, 40))
    .join(" ");
  $("ev-title").textContent = t("title_evidence");
  $("ev-cmd").textContent = it.name + (it.name === "submit_report" ? "" : " " + args);
  const r = it.json;
  const list = (a) => arr(a).map(str).join("  ");
  if (it.name === "submit_report" && it.verify) {
    ev.append(
      table(
        [t("th_check"), t("th_class"), t("th_value"), t("th_why")],
        objs(it.verify.checks).map((c) =>
          tr(
            null,
            [c.ok ? "yes" : "no", t(c.ok ? "pass" : "reject")],
            ["d nw", kindText(c)],
            ["m", checkKind(c) === "rule" && c.ok && c.clean != null ? t("dg_rule_ok", c.clean) : c.value],
            ["d", c.ok ? "" : whyText(c)],
          ),
        ),
      ),
    );
  } else if (!it.done) {
    ev.append(el("p", "empty", t("ev_running")));
  } else if (!it.ok || !r) {
    ev.append(el("div", "raw", it.text || ""));
  } else if (it.name === "decompile") {
    ev.append(
      kv([
        [t("k_function"), r.function],
        [t("k_size"), t("n_bytes", r.size)],
        [t("k_callers"), list(r.callers)],
        [t("k_callees"), list(r.callees)],
        [
          t("k_known"),
          objs(r.known_calls)
            .map((c) => str(c.written) + " = " + str(c.is))
            .join("  "),
        ],
        [t("k_note"), unusable(r) ? t("not_evidence") : null],
      ]),
      codeBlock(r.code, C_TOKEN),
    );
  } else if (it.name === "read_bytes") {
    ev.append(hexBlock(r.hexdump));
  } else if (it.name === "try_decode") {
    const notes = [
      unusable(r) ? t("not_evidence") : "",
      r.note ? t("note_keychar_decode", String.fromCharCode(parseInt(str(r.key), 16))) : "",
    ].filter(Boolean);
    ev.append(
      kv([
        [t("k_key"), r.key],
        [t("k_ratio"), Math.round(num(r.printable_ratio) * 100) + "%"],
        [t("k_note"), notes.join(lang === "zh" ? "。" : ". ")],
      ]),
    );
    if (arr(r.decoded_strings).length)
      ev.append(
        h3(t("h_decoded")),
        table(
          ["#", t("th_text")],
          arr(r.decoded_strings).map((s, i) => tr(null, ["r", String(i + 1)], ["m", s])),
        ),
      );
    ev.append(h3(t("h_bytes")), hexBlock(r.hexdump));
  } else if (it.name === "extract_config") {
    if (!r.found) {
      ev.append(
        kv([
          [t("k_result"), t(r.plaintext ? "plaintext" : "notfound")],
          [t("k_reason"), r.reason],
          [t("k_seen"), list(r.markers)],
        ]),
      );
      return;
    }
    ev.append(
      kv([
        [t("k_algo"), r.algorithm],
        [t("k_key"), r.key],
        [t("k_tablefn"), r.table_init_function],
        [t("k_credfn"), list(r.credential_functions)],
        [t("k_note"), r.note ? t("note_keychar", String.fromCharCode(parseInt(str(r.key), 16))) : null],
      ]),
    );
    ev.append(
      h3(t("h_entries"), t("count", objs(r.entries).length)),
      table([t("th_addr"), t("th_kind"), t("th_text"), t("th_port")], entryRows(r.entries)),
    );
    if (objs(r.credential_strings).length)
      ev.append(
        h3(t("h_creds"), t("count", objs(r.credential_strings).length)),
        table(
          [t("th_addr"), t("th_text")],
          objs(r.credential_strings).map((e) => tr(null, ["a", e.addr], ["m", e.text])),
        ),
      );
    if (objs(r.other_decoded_strings).length)
      ev.append(
        h3(t("h_others"), t("others_note")),
        table(
          [t("th_addr"), t("th_text")],
          objs(r.other_decoded_strings).map((e) => tr("dim", ["a", e.addr], ["m", e.text])),
        ),
      );
  } else if (it.name === "network_indicators") {
    ev.append(
      h3(t("h_plain")),
      table(
        [t("th_addr"), t("th_text"), t("th_usedby")],
        objs(r.plaintext_strings).map((e) => tr(null, ["a", e.addr], ["m", e.value], ["a", list(e.used_by)])),
      ),
    );
    ev.append(
      h3(t("h_const")),
      table(
        [t("th_ip"), t("th_const"), t("th_fn"), t("th_code"), ""],
        objs(r.ipv4_constants_in_code).map((e) =>
          tr(
            e.note ? "dim" : null,
            ["m", e.ip],
            ["a", e.constant],
            ["a", e.function],
            ["m", e.line],
            ["d", e.note ? t("dns") : ""],
          ),
        ),
      ),
    );
  } else if (it.name === "list_functions") {
    const biggest = Math.max(1, ...objs(r.functions).map((f) => num(f.size)));
    const rows = objs(r.functions).map((f) => {
      const traits = [f.xor_loop ? t("tr_xor") : "", f.calls_same_function ? t("tr_repeat", f.calls_same_function) : ""]
        .filter(Boolean)
        .join(lang === "zh" ? "，" : ", ");
      const row = tr(
        null,
        ["a", f.addr],
        ["r", str(f.size)],
        ["r", str(f.callers)],
        ["r", str(f.callees)],
        ["d", traits],
      );
      // a bar for the size, not a fade
      const pct = ((num(f.size) / biggest) * 100).toFixed(1);
      const bar = "linear-gradient(to left, " + LINE + " " + pct + "%, transparent " + pct + "%)";
      row.children[1].style.backgroundImage = bar;
      const go = jump(f.addr, select);
      if (go) {
        row.classList.add("act");
        row.onclick = go;
      }
      return row;
    });
    ev.append(table([t("th_addr"), t("th_size"), t("th_calledby"), t("th_calls"), t("th_trait")], rows));
  } else if (it.name === "strings") {
    ev.append(
      table(
        [t("th_addr"), t("th_text"), t("th_usedby")],
        objs(r.strings).map((e) => tr(null, ["a", e.addr], ["m", e.value], ["a", list(e.used_by)])),
      ),
    );
  } else if (it.name === "search_code") {
    ev.append(
      table(
        [t("th_fn"), t("th_code")],
        objs(r.matches).map((e) => tr(null, ["a", e.function], ["m", e.line])),
      ),
    );
  } else if (it.name === "xrefs") {
    ev.append(
      kv([
        [t("k_addr"), r.addr],
        [t("k_refby"), list(r.referenced_by_functions) || t("none")],
        [t("k_callby"), r.called_by ? list(r.called_by) || t("none") : null],
      ]),
    );
  } else if (it.name === "check_rule") {
    ev.append(
      kv([
        [t("k_compile"), r.compiles ? t("ok") : t("fail") + " " + txt(r.error)],
        [t("k_result"), r.timed_out ? t("dg_rule_slow") : null],
        [t("k_match"), r.compiles ? t(r.matches_sample ? "yes" : "no") : null],
        [t("k_clean"), r.clean_files_checked],
        [t("k_fp"), r.compiles ? (arr(r.false_positives).length ? list(r.false_positives) : "0") : null],
      ]),
    );
    ev.append(h3(t("h_rule")), codeBlock((it.args || {}).rule || "", Y_TOKEN));
  } else if (it.name === "sample_info") {
    ev.append(
      kv([
        ["SHA256", r.sha256],
        [
          t("k_cpu"),
          str(r.machine) +
            " " +
            t("bits", r.bits) +
            (lang === "zh" ? "，" : ", ") +
            t(r.endian === "big" ? "big" : "little"),
        ],
        [t("k_packer"), packer(r.packer)],
        [t("k_size"), t("n_bytes", r.size)],
        [t("k_function"), r.functions],
        [t("k_strings"), r.strings],
      ]),
    );
    ev.append(
      h3(t("h_blocks")),
      table(
        [t("th_name"), t("th_start"), t("th_size"), t("th_perm")],
        objs(r.memory_blocks).map((b) => tr(null, ["m", b.name], ["a", b.start], ["r", str(b.size)], ["m", b.perm])),
      ),
    );
  } else ev.append(el("div", "raw", JSON.stringify(r, null, 1)));
}
