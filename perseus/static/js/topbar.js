// The line at the top and the sample's name plate: what is on screen, the state of the run, and which of the
// replay controls are on show.
import { $, dots } from "./dom.js";
import { cpu, packer, short } from "./format.js";
import { arr, num, txt } from "./safe.js";
import { S } from "./state.js";
import { lang, t } from "./words.js";

// Paints all of it again from the shared state. Cheap, so it is called whenever any of that state changes.
export function paintTop() {
  // the name plate: the sample of the run, or the one under the pointer on the start page
  const f = $("facts");
  f.replaceChildren();
  if (S.sample) {
    const s = S.sample;
    $("plate-name").textContent = short(s.name, 16, 10);
    $("plate-name").className = "name";
    f.append(
      dots(cpu(s), txt(s.packer).startsWith("UPX (") ? t("upx_fixed_hdr") : packer(s.packer)),
      dots(
        t("n_bytes", num(s.unpacked_size).toLocaleString()),
        S.functions != null ? t("n_functions", S.functions) : null,
      ),
    );
  } else if (S.preview) {
    const x = S.preview;
    $("plate-name").textContent = short(x.name, 16, 10);
    $("plate-name").className = "name";
    if (x.machine) f.append(dots(cpu(x), packer(x.packer, true)), dots(t("n_bytes", num(x.size).toLocaleString())));
  } else {
    $("plate-name").textContent = t("no_sample");
    $("plate-name").className = "name none";
  }

  // The replay controls: pause while a recording plays; play it again once the run on screen has ended, live or
  // recorded; the speed for both.
  const playing = S.replaying && S.live;
  const over = S.showingRun && !S.live && !!S.run;
  const listed = !S.showingRun && arr((S.homeState || {}).runs).length > 0;
  $("trace-title").textContent = t(S.showingRun ? "title_trace" : "h_runs");
  $("trace-hint").hidden = !listed;
  $("pause").hidden = !playing;
  $("pause").textContent = t(S.paused ? "resume" : "pause");
  $("again").hidden = !(playing || over);
  $("rate").hidden = !(playing || over || listed);

  // the state of the run, and the labels that have no element of their own to carry a data-t
  const st = $("status");
  st.textContent = (playing ? t(S.paused ? "paused" : "replay") + " " : "") + t(S.status[0]);
  st.className = S.status[1] + (playing && S.paused ? " hold" : "");
  $("home").title = t("home_label");
  $("rate").title = t("speed_label");
  $("rate").setAttribute("aria-label", t("speed_label"));
  $("lang").textContent = lang === "zh" ? "EN" : "中文";
  $("lang").setAttribute("aria-label", lang === "zh" ? "Switch language to English" : "切換為中文");
}

// The word of the status line, as a key of the word tables, and the class that colours its mark.
export function setStatus(key, cls) {
  S.status = [key, cls || ""];
  paintTop();
}
