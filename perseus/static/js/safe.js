// Taking values that may be anything, without throwing.
//
// What an event or the backend holds is not always what the viewer expects: a model chooses its tool arguments, and
// a log can be old or edited by hand. These take any value and never throw.

// Any value as text. String() alone does throw, on an object with a key of its own named toString whose value is no
// function.
export const str = (v) => {
  if (typeof v === "string") return v;
  try {
    return JSON.stringify(v) ?? String(v);
  } catch (e) {
    return "?";
  }
};

export const txt = (v) => (v == null ? "" : str(v));
export const num = (v) => (Number.isFinite(v) ? v : 0);
export const arr = (v) => (Array.isArray(v) ? v : []);

// A list of records, without what is none.
export const objs = (v) => arr(v).filter((x) => x && typeof x === "object");

// What the browser keeps between visits: store(k) reads and store(k, v) writes. A browser that refuses to keep
// anything gives null.
export const store = (k, v) => {
  try {
    if (v === undefined) return localStorage.getItem(k);
    localStorage.setItem(k, v);
  } catch (e) {
    return null;
  }
};
