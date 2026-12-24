// The byte map: what kinds of bytes each part of the sample holds, where the model has read, where the config
// table sits and where the selected step looked. Also the small fingerprint drawn beside each sample.
import { $, el } from "./dom.js";
import { BODY, BRIGHT, BYTE, DIM, GROUND, LINE, MONO, SUB } from "./palette.js";
import { txt } from "./safe.js";
import { S } from "./state.js";
import { t } from "./words.js";

// Where an address of the sample falls on a map that is w wide, or null if no block holds it.
export function mapX(addr, w) {
  if (!S.map) return null;
  for (const b of S.map.blocks)
    if (addr >= b.start && addr < b.start + b.size) return ((b.off + addr - b.start) / S.map.total) * w;
  return null;
}

// One stacked bar per slice; zero bytes leave the ground showing.
function drawCells(g, cells, x0, y0, w, h) {
  cells = txt(cells);
  const n = cells.length / 4;
  const bw = w / n;
  for (let i = 0; i < n; i++) {
    let y = y0 + h;
    for (let k = 0; k < 3; k++) {
      const v = (parseInt(cells[i * 4 + k + 1], 16) / 15) * h;
      if (v > 0) {
        g.fillStyle = BYTE[k];
        g.fillRect(x0 + i * bw, y - v, Math.max(bw, 1), v);
        y -= v;
      }
    }
  }
}

// The small version shown beside each sample.
export function fingerprint(cells) {
  const c = el("canvas", "thumb");
  const dpr = window.devicePixelRatio || 1;
  c.width = 144 * dpr;
  c.height = 15 * dpr;
  const g = c.getContext("2d");
  g.scale(dpr, dpr);
  drawCells(g, cells, 0, 0, 144, 15);
  return c;
}

// [left, width, x, text] of the selected step's address label, if it has one.
function cursorLabel(w) {
  const cur = S.items[S.sel];
  const x = cur && cur.addr != null ? mapX(cur.addr, w) : null;
  if (x == null) return null;
  const g = $("mapc").getContext("2d");
  const label = "0x" + cur.addr.toString(16);
  g.font = MONO;
  const tw = g.measureText(label).width + 10;
  return [x + tw + 2 > w ? x - tw : x, tw, x, label];
}

// Draws the whole map again: the bytes, the ruler of blocks under them, and the marks above them. Before a run
// there is nothing to draw but the fingerprint of the sample under the pointer.
export function drawMap() {
  const c = $("mapc");
  const w = c.clientWidth;
  const h = c.clientHeight;
  const dpr = window.devicePixelRatio || 1;
  const m = S.map;
  c.width = w * dpr;
  c.height = h * dpr;
  const g = c.getContext("2d");
  g.scale(dpr, dpr);
  g.clearRect(0, 0, w, h);
  const peek = !m && S.preview && S.preview.thumb;
  $("maphint").hidden = !!m || !!peek;
  $("legend").hidden = !m && !peek;
  const top = 24;
  const base = h - 24;
  if (peek) {
    drawCells(g, peek, 0, top, w, base - top);
    g.fillStyle = LINE;
    g.fillRect(0, base + 1, w, 1);
    return;
  }
  if (!m) return;
  drawCells(g, m.cells, 0, top, w, base - top);
  g.textBaseline = "alphabetic";
  const at = cursorLabel(w);

  // ruler: where each block starts, its name and address
  g.fillStyle = LINE;
  g.fillRect(0, base + 1, w, 1);
  let lastLabel = -200;
  for (const b of m.blocks) {
    const x = (b.off / m.total) * w;
    g.fillStyle = DIM;
    g.fillRect(Math.round(x), base + 1, 1, 6);
    if (x - lastLabel > 130 && x < w - 60) {
      g.font = MONO;
      g.fillStyle = BODY;
      g.fillText(b.name, x + 5, h - 6);
      const nw = g.measureText(b.name).width;
      g.fillStyle = SUB;
      g.fillText("0x" + b.start.toString(16), x + nw + 12, h - 6);
      lastLabel = x;
    }
  }

  // every address the model has looked at
  g.fillStyle = BRIGHT;
  g.globalAlpha = 0.75;
  for (const it of S.items) {
    const x = it.addr != null ? mapX(it.addr, w) : null;
    if (x != null) g.fillRect(Math.round(x) - 1, top - 7, 2, 6);
  }
  g.globalAlpha = 1;

  // where the encrypted table sits
  if (S.table) {
    const x1 = mapX(S.table[0], w);
    const x2 = mapX(S.table[1], w);
    if (x1 != null && x2 != null) {
      const label = t("map_table");
      g.font = MONO;
      g.fillStyle = BRIGHT;
      g.fillRect(x1, top - 10, Math.max(x2 - x1, 3), 2);
      g.fillRect(x1, top - 10, 1, 7);
      g.fillRect(Math.max(x2, x1 + 3) - 1, top - 10, 1, 7);
      const lw = g.measureText(label).width;
      const lx = Math.max(4, x1 - lw - 8);
      if (!at || lx + lw < at[0] || lx > at[0] + at[1]) g.fillText(label, lx, top - 5);
    }
  }

  // the step on screen
  if (at) {
    const [lx, tw, x, label] = at;
    g.font = MONO;
    g.fillStyle = BRIGHT;
    g.fillRect(Math.round(x) - 1, 0, 2, base);
    g.fillRect(lx, 0, tw, 15);
    g.fillStyle = GROUND;
    g.fillText(label, lx + 5, 12);
  }
}
