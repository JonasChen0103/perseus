// Showing a run: following one that is in progress, or replaying a recorded one at the chosen speed.
import { api } from "./api.js";
import { $ } from "./dom.js";
import { feed, resetView } from "./events.js";
import { mmss } from "./format.js";
import { num } from "./safe.js";
import { S } from "./state.js";
import { paintTop, setStatus } from "./topbar.js";

// clear() ends whatever run was being shown: a loop that finds the token changed stops feeding its events.
let token = 0;

// When the run on screen began, on the page's own clock. Known once the first event of a live run has arrived.
let clockBase = null;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Takes the run off the screen and stops its clock. Gives the token that the next run is shown under.
export function clear() {
  token++;
  S.paused = false;
  S.run = null;
  S.events = [];
  S.live = false;
  S.replaying = false;
  clearInterval(S.clockTimer);
  clockBase = null;
  $("clock").textContent = "";
  resetView();
  S.status = ["status_idle", ""];
  paintTop();
  return token;
}

// Shows a run that is in progress: asks the backend for its new events until the one that ends it has come.
export async function follow(run) {
  const mine = clear();
  S.run = run;
  S.following = run;
  S.showingRun = true;
  S.live = true;
  $("trace-empty").hidden = true;
  setStatus("status_prep", "run");
  let cursor = 0;
  S.clockTimer = setInterval(() => {
    if (clockBase != null) $("clock").textContent = mmss((performance.now() - clockBase) / 1000);
  }, 500);
  for (;;) {
    let batch;
    try {
      batch = (await api("/api/events?run=" + encodeURIComponent(run) + "&since=" + cursor)).events;
    } catch (e) {
      batch = [];
    }
    if (mine !== token) return;
    for (const ev of batch) {
      if (clockBase == null) clockBase = performance.now() - num(ev.t) * 1000;
      feed(ev);
    }
    cursor += batch.length;
    if (batch.some((ev) => ev.type === "done")) break;
    await sleep(600);
  }
  S.following = null;
}

// Plays a recorded run: its events one after another, as far apart as they were recorded, divided by the speed. No
// wait is longer than 1.2 seconds.
export async function replay(run) {
  const { events } = await api("/api/events?run=" + encodeURIComponent(run) + "&since=0");
  const mine = clear();
  S.run = run;
  S.following = null;
  S.showingRun = true;
  S.live = true;
  S.replaying = true;
  $("trace-empty").hidden = true;
  $("new").hidden = false;
  setStatus("status_prep", "run");
  let prev = 0;
  for (const ev of events) {
    await sleep(Math.min(((num(ev.t) - prev) * 1000) / S.rate, 1200));
    while (S.paused && mine === token) await sleep(100);
    if (mine !== token) return;
    prev = num(ev.t);
    $("clock").textContent = mmss(ev.t);
    feed(ev);
  }
  // a recording that stops before its last event is over all the same
  if (S.live) {
    S.live = false;
    paintTop();
  }
}
