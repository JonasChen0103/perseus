// Drives the viewer for test_viewer.py, which puts this first in the served page as an external script: it runs
// before the page's own markup is read, and so hears of everything that goes wrong from then on. It uses nothing
// but the page's own controls, so it runs the same against any way the viewer's code is laid out. What it saw is
// left in <pre id="drive-out">.
//
// The address ends in #<lang>:<scenario>. Scenario "all" replays every recorded run, opens the evidence of every
// step, switches the language and back, and records the text of every pane. Scenario "controls" exercises pause,
// resume, the speed, replaying again and the link back to the start page.
(async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const $ = (id) => document.getElementById(id);
  const until = async (f, ms) => {
    for (let t = 0; t < ms; t += 50) {
      if (f()) return true;
      await sleep(50);
    }
    return false;
  };
  const text = (e) => (e ? e.textContent.replace(/\s+/g, " ").trim() : null);
  const all = (q) => [...document.querySelectorAll(q)];
  const [want, scenario] = (location.hash.slice(1) || "en:all").split(":");
  const out = { lang: want, scenario, problems: [], runs: [] };

  // problems: script errors, rejected promises, console.error calls and violations of the content security policy
  window.addEventListener("error", (e) => out.problems.push("error: " + e.message));
  window.addEventListener("unhandledrejection", (e) =>
    out.problems.push("rejection: " + ((e.reason && e.reason.message) || e.reason)),
  );
  document.addEventListener("securitypolicyviolation", (e) =>
    out.problems.push("csp: " + e.violatedDirective + " " + e.blockedURI),
  );
  const ce = console.error;
  console.error = (...a) => {
    out.problems.push("console.error: " + a.map(String).join(" ").slice(0, 200));
    ce(...a);
  };

  // what a control shows, or null if it is hidden; for a choice, its options with the one in force in brackets
  const shown = (id) => {
    const e = $(id);
    if (!e || e.hidden) return null;
    return e.classList.contains("choice")
      ? [...e.children]
          .map((b) => (b.getAttribute("aria-pressed") === "true" ? "[" + b.textContent + "]" : b.textContent))
          .join(" ")
      : e.textContent;
  };
  const head = (id) => text(document.querySelector("#" + id + " > header"));
  // the text of everything on the page
  const snap = () => ({
    top: text($("top")),
    status: $("status").className,
    plate: text($("plate")),
    traceHead: head("p-trace"),
    trace: text($("trace")),
    evHead: head("p-ev"),
    ev: text($("ev")),
    repHead: head("p-rep"),
    rep: text($("rep")),
    marks: all("#rep .find .top").map(text),
    struck: all("#rep .creds s").map(text),
    controls: ["pause", "again", "rate", "new", "latest", "stix", "print", "trace-hint"]
      .map((k) => k + "=" + shown(k))
      .join(" | "),
  });
  const rows = () => all("#trace li.pick");
  const over = () => !$("again").hidden && $("pause").hidden;

  // wait for the start page, and put it in the wanted language
  out.ready = await until(() => rows().length > 0, 15000);
  if (document.documentElement.lang.startsWith("zh") !== (want === "zh")) {
    $("lang").click();
    await sleep(200);
  }
  out.icon = document.querySelector("link[rel=icon]").getAttribute("href");
  out.mark = document.querySelector(".brand img").naturalWidth;
  out.home = snap();
  const n = rows().length;
  const speed = (v) =>
    $("rate")
      .querySelector('button[value="' + v + '"]')
      .click();

  if (scenario === "controls") {
    // The two waits below end in the middle of a quiet stretch of the first recorded run, where no event is due
    // for some 400 ms either way: at 4x between its events at 10.47 s and 22.94 s, and at 16x likewise. A wait
    // that ended close to an event would make the recording depend on which of the two came first.
    rows()[0].click();
    await until(() => !$("pause").hidden, 5000);
    await sleep(3100);
    $("pause").click();
    await sleep(200);
    const a = snap();
    const count = rows().length;
    await sleep(5000);
    out.pauseHolds = rows().length === count && count > 0;
    out.paused = a;
    $("pause").click();
    speed(16);
    out.ended = await until(over, 600000);
    await sleep(200);
    out.finished = snap();
    $("again").click();
    await until(() => !$("pause").hidden, 5000);
    await sleep(1000);
    out.again = snap();
    $("home").click();
    await sleep(1500);
    out.afterBrand = snap();
    out.sameDocument = window.__driven === undefined;
    window.__driven = 1;
  } else {
    speed(16);
    for (let i = 0; i < n; i++) {
      rows()[i].click();
      const ended = await until(over, 600000);
      await sleep(100);
      const r = { ended, end: snap(), steps: [] };
      for (const li of rows()) {
        li.click();
        await sleep(0);
        r.steps.push({ head: head("p-ev"), ev: text($("ev")) });
      }
      $("lang").click();
      await sleep(100);
      r.switched = snap();
      $("lang").click();
      await sleep(100);
      r.back = snap();
      out.runs.push(r);
      $("new").click();
      await until(() => rows().length === n && $("again").hidden, 10000);
      await sleep(100);
    }
  }

  const pre = document.createElement("pre");
  pre.id = "drive-out";
  pre.hidden = true;
  pre.textContent = JSON.stringify(out);
  document.body.append(pre);
})();
