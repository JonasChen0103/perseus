# The viewer's check

`test_viewer.py` opens the viewer in headless Chrome and compares what it shows with the recordings kept in
`expected/`. It needs no backend, no containers and no fonts. A stand-in inside the test serves the viewer's files
from `perseus/static/`, the two recorded runs in `data/runs/` and the fixed start page in `data/state.json`, with
the same `Content-Security-Policy` header as `perseus/web.py`.

`driver.js` is put first in the served page. It works the page with the page's own controls and records the text
of every pane.

| Recording | What the driver does |
|---|---|
| `all-en.json`, `all-zh.json` | replays each run, opens the evidence of every step, switches the language and back |
| `controls-zh.json` | pauses, resumes, changes the speed, replays again, follows the link back to the start page |

A test fails when a recording differs from its golden file, and when the page raised a script error, a rejected
promise, a call of `console.error` or a violation of the policy.

## Running it

From the repository root:

```bash
python -m pytest tests/viewer
```

or, with nothing installed but [uv](https://docs.astral.sh/uv/):

```bash
uv run --no-project --with pytest python -m pytest tests/viewer
```

The browser is looked for in the environment variable `CHROME`, then in the usual install paths of Chrome and
Chromium on Windows, macOS and Linux, then on `PATH`. If there is none the tests are skipped. `CHROME_ARGS` takes
further flags for the browser, for example `--no-sandbox` where it runs as root in a container.

The three tests take about ten seconds together. The page runs on Chrome's virtual time, so a replay that lasts
minutes on screen is over at once.

## After an intended change to the viewer

1. Format what you changed. The settings are in `.prettierrc.json`. The markup is formatted with its white space
   kept exactly as it is, because white space between two tags is text in the page:

   ```bash
   npx --yes prettier@3.10.3 --write perseus/static tests/viewer/driver.js
   ```

2. Record the golden files again:

   ```bash
   VIEWER_RENEW=1 python -m pytest tests/viewer
   ```

   In PowerShell: `$env:VIEWER_RENEW = "1"; python -m pytest tests/viewer; Remove-Item Env:VIEWER_RENEW`

3. Read `git diff tests/viewer/expected`. Every line in it should be a change you meant to make.

With `VIEWER_RENEW` set the tests still fail on a problem the page raised, and write nothing for that recording.

## The data

Both runs are of the benign test fixture `fixture-arm-upx-tampered`: `20261224-051549-fe1a` with a report in
English and `20261224-040836-27f8` with one in Chinese. The repository's `.gitignore` leaves out every folder named
`runs`, because the event logs of real samples never go into git. The `.gitignore` in this folder takes
`data/runs/` back in.

The `controls` recording is taken at two fixed moments of a replay. `driver.js` places both in a stretch of the
first run where no event is due, and says so where it waits. If the runs in `data/` are ever replaced, move those
two waits to match.
