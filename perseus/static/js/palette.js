// The colours and the data typeface, read from the stylesheet for what the script draws itself: the canvases and
// the size bars. The palette lives in viewer.css. This only looks it up, once, when the page loads.

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

// One colour per kind of byte, used wherever bytes are drawn: printable text, other values below 0x80, values from
// 0x80 up.
export const BYTE = [css("--read"), css("--low"), css("--addr")];
export const BRIGHT = css("--head");
export const BODY = css("--body");
export const SUB = css("--sub");
export const DIM = css("--dim");
export const LINE = css("--line");
export const GROUND = css("--bg");
export const MONO = "11px " + css("--mono");
