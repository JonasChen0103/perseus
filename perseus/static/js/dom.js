// Small helpers for building the page.
//
// Everything that comes from a sample or from the model is untrusted. It reaches the page only as text nodes: el()
// sets textContent, and nothing in the viewer assigns innerHTML.
import { str } from "./safe.js";
import { t } from "./words.js";

export const $ = (id) => document.getElementById(id);

// A new element with a class and a text, either of which may be left out.
export const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = str(text);
  return e;
};

// A table row. Each cell is given as [class, text].
export const tr = (cls, ...cells) => {
  const r = el("tr", cls);
  for (const [c, text] of cells) r.append(el("td", c, text));
  return r;
};

// A table under a row of headings, or a line saying that there is nothing to show.
export const table = (heads, rows) => {
  if (!rows.length) return el("p", "empty", t("no_rows"));
  const tb = el("table");
  const h = el("tr");
  for (const x of heads) h.append(el("th", null, x));
  tb.append(h, ...rows);
  return tb;
};

// A heading, with a note in small print after it if there is one.
export const h3 = (text, note) => {
  const h = el("h3", null, text);
  if (note) h.append(el("small", null, note));
  return h;
};

// A list of names and values. A pair whose value is missing or empty is left out.
export const kv = (pairs) => {
  const d = el("dl", "kv");
  for (const [k, v] of pairs) if (v != null && v !== "") d.append(el("dt", null, k), el("dd", null, v));
  return d;
};

// Marks the option in force among the buttons of a choice.
export const choose = (box, value) => {
  for (const b of box.children) b.setAttribute("aria-pressed", String(b.value === String(value)));
};

// The parts that are present, on one line with a dot between them.
export const dots = (...parts) => {
  const d = el("div");
  parts.filter(Boolean).forEach((p, i) => {
    if (i) d.append(el("i", "dot", "•"));
    d.append(p);
  });
  return d;
};
