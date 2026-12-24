// Decompiled C, YARA rules and hexdumps, set as coloured text.
import { el } from "./dom.js";
import { arr, str } from "./safe.js";

// One pattern for each language. Its five groups are, in this order: comment, string, number, symbol, keyword.
// The class of a piece of text is the one at the number of the group that matched it.
const CLASSES = [null, "c-com", "c-str", "c-num", "c-sym", "c-kw"];
const pattern = (...groups) => new RegExp(groups.join("|"), "g");
const NUMBER = String.raw`\b(0x[0-9a-fA-F]+|\d+)\b`;

const C_KEYWORDS =
  "if|else|while|do|for|return|switch|case|break|continue|goto|default|void|int|uint|char|uchar|short|ushort|" +
  String.raw`long|ulong|longlong|ulonglong|byte|bool|undefined\d?|code|float|double|struct|sizeof|true|false`;

export const C_TOKEN = pattern(
  String.raw`(\/\*.*?\*\/|\/\/.*$)`,
  String.raw`("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`,
  NUMBER,
  String.raw`\b((?:FUN|DAT|PTR|LAB|SUB|UNK|thunk|s)_[0-9A-Za-z_]+)\b`,
  String.raw`\b(${C_KEYWORDS})\b`,
);

const Y_KEYWORDS =
  "rule|meta|strings|condition|and|or|not|any|all|of|them|uint8|uint16|uint32|filesize|at|in|ascii|wide|nocase|import";

export const Y_TOKEN = pattern(
  String.raw`(\/\/.*$)`,
  String.raw`("(?:[^"\\]|\\.)*")`,
  NUMBER,
  String.raw`(\$\w*)`,
  String.raw`\b(${Y_KEYWORDS})\b`,
);

// The lines of a text that are not blank, numbered by the stylesheet, with every piece the pattern finds in its
// colour.
export function codeBlock(text, token) {
  const pre = el("div", "code");
  for (const line of str(text)
    .split("\n")
    .filter((x) => x.trim())) {
    const div = el("div");
    const span = el("span");
    let last = 0;
    token.lastIndex = 0;
    for (let m; (m = token.exec(line));) {
      if (m.index > last) span.append(line.slice(last, m.index));
      span.append(el("span", CLASSES[m.findIndex((x, k) => k > 0 && x != null)], m[0]));
      last = m.index + m[0].length;
      if (!m[0].length) token.lastIndex++;
    }
    span.append(line.slice(last) || (last ? "" : " "));
    div.append(span);
    pre.append(div);
  }
  return pre;
}

// A hexdump as the worker prints it: address, bytes, then the same bytes as text. Each byte takes the colour of
// its kind: zero, printable, or 0x80 and above.
export function hexBlock(lines) {
  const pre = el("div", "hex");
  for (const line of arr(lines).map(str)) {
    const m = /^([0-9a-f]+)\s\s(.*?)\s\s+\|(.*)\|$/.exec(line);
    if (!m) {
      pre.append(line + "\n");
      continue;
    }
    pre.append(el("span", "ad", m[1]), "  ");
    for (const b of m[2].split(" ")) {
      const v = parseInt(b, 16);
      pre.append(el("span", v === 0 ? "z" : v >= 0x80 ? "h" : v >= 32 && v < 127 ? "p" : null, b), " ");
    }
    pre.append(" ".repeat(Math.max(0, (16 - m[2].split(" ").length) * 3)), " ", el("span", "as", m[3]), "\n");
  }
  return pre;
}
