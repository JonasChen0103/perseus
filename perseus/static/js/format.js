// How facts about a sample, a run or a check are put into words.
import { num, str, txt } from "./safe.js";
import { L, lang, t } from "./words.js";

// Seconds as minutes and seconds.
export const mmss = (s) => {
  s = Math.max(0, Math.floor(num(s)));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
};

// A long name cut in the middle, keeping its first a and last b characters.
export const short = (s, a = 12, b = 8) => {
  s = txt(s);
  return s.length > a + b + 1 ? s.slice(0, a) + "…" + s.slice(-b) : s;
};

export const cpu = (x) => str(x.machine) + " " + str(x.bits) + (x.endian === "big" ? " BE" : " LE");

// What the worker says about the packer, in the reader's language. The brief form is for table cells.
export const packer = (p, brief) => {
  p = txt(p);
  if (p === "none") return t("packer_none");
  if (p.startsWith("UPX (")) return t(brief ? "upx_fixed_short" : "packer_upx_fixed");
  if (p === "UPX") return brief ? "UPX" : t("packer_upx");
  return brief || !p ? p : t("packer_other", p);
};

// Runs recorded before the events became language-neutral carry Chinese labels; map them over.
const OLD_KIND = {
  C2: "c2",
  回報位址: "scan_receiver",
  誘餌位址: "decoy",
  帳密字串: "credential",
  字串: "string",
  函式位址: "function",
  偵測規則: "rule",
};

// What kind of item a check of the report is about, the name of that kind, and why the check failed.
export const checkKind = (c) => {
  const k = str(c.kind);
  return Object.hasOwn(OLD_KIND, k) ? OLD_KIND[k] : k;
};
export const kindText = (c) => L[lang]["ck_" + checkKind(c)] || c.kind;
export const whyText = (c) => txt(L[lang]["why_" + str(c.why)] || c.why) + (c.detail ? " " + str(c.detail) : "");
