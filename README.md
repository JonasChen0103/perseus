<p align="center">
  <img src="docs/banner.png" alt="Perseus. A language model analyses Mirai malware. Every indicator it reports is checked against the sample." width="100%">
</p>

<p align="center"><strong>English</strong> | <a href="README.zh-TW.md">繁體中文</a></p>

Perseus is a static-analysis workstation for Linux malware of the Mirai family. You give it a
sample. It unpacks and decompiles the sample in an isolated container, lets a language model
investigate through a small set of read-only tools, and produces a report in which every indicator
has been checked against what the tools actually returned.

It is built to run on a self-hosted, open-weight model. Any OpenAI-compatible endpoint works,
including LM Studio and Ollama.

Perseus in the myth looked at Medusa only in the reflection on his shield. This tool never runs a
sample. It reads the decompiled code.

<p align="center">
  <img src="docs/screenshots/report.png" alt="A finished run: the steps the model took, the verification of its report, and the report" width="100%">
</p>

## Screenshots

The run shown is of the benign test fixture described under [Quick start](#quick-start).

**Start page.** The samples in quarantine, each with a fingerprint of its bytes, the past runs,
and the isolation checks of the analysis container.

<p align="center">
  <img src="docs/screenshots/home.png" alt="Start page with the sample list, past runs and isolation checks" width="100%">
</p>

**During a run.** On the left every step the model took and why. In the middle what the tool
returned for the selected step, here the decompiled function that fills the config table. The strip
at the top is the sample's bytes, with a mark wherever the model has read.

<p align="center">
  <img src="docs/screenshots/analysis.png" alt="A run with a decompiled function in the evidence pane" width="100%">
</p>

**The report.** Each indicator carries a mark saying whether it was found in what the tools
returned. The middle pane lists every check of the submitted report.

<p align="center">
  <img src="docs/screenshots/report.png" alt="The report pane with verification marks beside each indicator" width="100%">
</p>

## What a run looks like

1. Intake. The file is identified as an ELF, checked for a packer, and unpacked. UPX is handled,
   including builds whose UPX header was tampered with to defeat `upx -d`.
2. Decompilation. Ghidra analyses the sample headless and exports its functions, strings,
   cross-references and memory image.
3. Investigation. The model follows an analysis playbook and decides which tools to call: extract
   the config table, list hard-coded addresses, decompile a function, read bytes, test a decoding
   key, test a detection rule.
4. Verification. The model hands in a structured report. A value is accepted only if it appears,
   whole and word for word, in what a tool showed of the sample during the same run, and a YARA
   rule only if it compiles, matches the sample and, within a time limit, matches none of about
   400 clean binaries. A rejected report goes back to the model with the list of unsupported items.
5. Report. The viewer shows the trace, the evidence behind each step and the report, with every
   item marked verified or unverified.

If the model does not finish, or its stage fails for any other reason (the endpoint goes away, the
model sends something that cannot be used), the viewer shows what the deterministic extractor
found on its own and says that no model interpreted it.

## Design

### Indicators must come from tool output

A language model can produce a plausible C2 address that is in no part of the binary. Perseus
accepts an indicator only when a tool returned it, so every value in a report is known to be in
the sample.

Only the sample's own content counts, and it is picked out of each result field by field: decoded
table entries, strings, decompiled code, the strings a byte read touches, and what the sample's own
key decodes at its config table. Whatever a tool adds itself does not count: field names, counts,
offsets, error messages, a rule's verdict. Those can be made to repeat what the model sent.

Where a piece of content starts and stops is never the model's choice either. A byte read or a
decoding returns every string it touches from its first byte to its last, whatever range was asked
for, and decompiled code comes in whole lines. Read from the middle of `evil.example.org`, the
tool still shows `evil.example.org`, so `example.org` cannot be cut out of it. A string that cannot
be given whole is left out instead of cut: one that runs on for more than 1024 bytes past the range
read, or from one memory block into the next.

A decoding counts only with the key the deterministic extractor found for the sample, and only for
bytes within 2048 bytes of a table entry or credential string that the extractor listed. A key the
model picks can turn stored bytes into text the sample does not hold, and so can the right key
applied to code or other data, where short strings turn up by chance. Any other decoding is shown
to the model and kept out of the evidence.

A value must match as a whole word, so part of a host name does not pass for the host. It must
also lie within one piece of content: two values that tools showed apart do not add up to a longer
one. An address must be a bare IPv4 address or host name, and a port must come from the config
table or from decompiled code. An IPv4 address written into the summary or another free-text
field, which includes the name of an attack method and the text of the YARA rule, is checked like
any other. A report with nothing that can be checked is rejected instead of counting as verified.
So is one that lists the same address and port under two roles, as the C2 and as a decoy for
example: which of the two is right is the model's reading, but that both were given is plain.

The names and keywords the decompiler writes into its C, such as `FUN_00401276`, `local_18` or
`undefined4`, are part of the decompiled code and pass as strings too. They are no finding about
the sample.

### Deterministic extraction first

Stock Mirai and most forks store their config in a table obfuscated with a single-byte XOR.
Perseus recovers that table by brute force over the memory image, with no model involved. The
model handles what needs judgement: variants that keep their C2 outside the table, deciding which
of several addresses the bot connects to, and explaining the result.

### One family

The playbook in [`skills/mirai`](skills/mirai) encodes how an analyst approaches Mirai. A narrow
scope lets a mid-sized open-weight model do the job. Supporting another family means writing
another playbook in the same Agent Skills format.

### Confined samples

Everything that touches sample bytes runs in a container with no network. The model, the web
viewer and the downloader handle only text derived from the sample, or the encrypted archive as
downloaded.

## Architecture

```
app container (has network)                    worker container (no network)
agent loop, viewer, model client   ── Unix ──▶  unpacking, Ghidra, byte reads,
sees text only                       socket     decoding, YARA; holds the samples
```

| Path | Role |
|---|---|
| `perseus/worker/` | The worker's side, the only code that reads sample bytes. One module to a job: |
| `perseus/worker/server.py`, `tools.py` | Socket server inside the worker, and one handler for each tool |
| `perseus/worker/storage.py`, `isolation.py` | How samples are kept at rest, and the isolation checks |
| `perseus/worker/intake.py` | Intake from the inbox: ELF identification, UPX unpacking, repair of tampered UPX headers |
| `perseus/worker/ghidra.py`, `dump.py` | The headless Ghidra run, and the analysed program that the tools read |
| `perseus/worker/mirai.py` | Deterministic config extraction (single-byte XOR brute force) |
| `perseus/worker/indicators.py`, `rules.py` | Addresses outside the config table, and the test of a YARA rule |
| `ghidra_scripts/DumpProgram.java` | Ghidra headless export script |
| `perseus/agent.py`, `tools.py`, `llm.py` | Agent loop, tool schema, OpenAI-compatible model client |
| `perseus/verify.py` | Report verification |
| `perseus/stix.py` | STIX 2.1 export of a finished run |
| `perseus/attack.json` | MITRE ATT&CK technique IDs and names, used to check the ones a report cites |
| `perseus/pipeline.py`, `events.py` | One run from sample to report, and the event log it is written to |
| `perseus/web.py` | Viewer backend, standard library only |
| `perseus/static/` | The single-page viewer: `index.html`, `viewer.css` and ES modules under `js/`, one for each pane and concern. No build step |
| `perseus/fetch.py`, `census.py` | MalwareBazaar download, and a batch census of the deterministic stages |
| `perseus/client.py` | Client for the worker's socket, also a command for calling one tool by hand |
| `skills/mirai/` | Analysis playbook and stock-Mirai reference |
| `tests/worker/`, `tests/app/`, `tests/viewer/` | Tests of the two sides and of the viewer, see [Tests](#tests) |
| `tests/fixture/` | Generator for benign test binaries that mimic Mirai's config layout |

Each image holds its own side only: the worker image `perseus/worker/`, the app image everything
else under `perseus/`.

Each run is recorded in `runs/<id>/events.jsonl`, one JSON object per line. The viewer tails it
live and can replay it later. Events carry data and codes instead of display text, so a run can be
shown in either language.

## Requirements

- Docker Desktop, or Docker Engine with Compose v2
- An OpenAI-compatible chat completions endpoint with tool calling, serving a model loaded with a
  context length of at least 32,768 tokens. With the default settings, one request of a recorded
  run reached about 25,000 tokens.
- About 4 GB of disk for the images. The first build downloads Ghidra.

## Quick start

```bash
git clone https://github.com/JonasChen0103/perseus.git
cd perseus
cp .env.example .env          # set the model endpoint, see Configuration
docker compose up -d --build
```

On Linux, create the run-log directory for the app's user before the first start. Docker would
otherwise create it owned by root, and the app, which runs as uid 10001, could not write to it.
Docker Desktop on Windows and macOS does not need this.

```bash
mkdir -p runs && sudo chown 10001:10001 runs
```

Open <http://127.0.0.1:8765>.

To try it without real malware, build the test fixtures. They copy only the layout of Mirai's
config table and credential list and contain no network or attack code:

```bash
docker build -f docker/fixture.Dockerfile -t perseus-fixture .
docker run --rm -v perseus_inbox:/out perseus-fixture
```

Then pick `fixture-arm-upx-tampered` in the viewer.

## Configuration

Settings live in `.env`, which git ignores.

| Variable | Meaning |
|---|---|
| `PERSEUS_BASE_URL` | Base URL of the endpoint, for example `http://host.docker.internal:1234/v1` for LM Studio on the same machine |
| `PERSEUS_API_KEY` | Key or token for that endpoint, if it needs one |
| `PERSEUS_MODEL` | Model name as the endpoint lists it |
| `PERSEUS_MODEL_LABEL` | Optional. The name the viewer shows for that model, also in past runs made with it. Unset shows `PERSEUS_MODEL`. The endpoint and the logs in `runs/` always get the real name |
| `PERSEUS_ENDPOINT_LABEL` | Optional. The name the viewer shows for where the model runs, also in past runs made at the same host. Unset shows the host name in `PERSEUS_BASE_URL`. Requests still go to `PERSEUS_BASE_URL`, and the logs in `runs/` and error messages keep the real host name |
| `ABUSE_CH_AUTH_KEY` | Optional. Free key from <https://auth.abuse.ch/>, needed to download samples by SHA256 |
| `PERSEUS_MAX_STEPS` | Maximum model turns per run. Default 30. A run also ends once it has made three times as many tool calls |
| `PERSEUS_CONTEXT_CHARS` | Conversation size, in characters, before old tool output is trimmed. Default 60000. The tool definitions and the playbook come on top of it, so the default needs a context length of about 32k tokens. Lower it for a smaller context |
| `PERSEUS_MAX_TOKENS` | Output limit per turn. Unset uses the endpoint's default |
| `PERSEUS_TEMPERATURE` | Default 0.2 |
| `PERSEUS_EXTRA_BODY` | Extra request fields as JSON, for provider-specific options |
| `PERSEUS_ECHO_REASONING` | Set to `0` to stop sending `reasoning_content` back. Some thinking-mode APIs require it, which is why it is on by default |
| `PERSEUS_SESSION_HEADER` | Name of a per-conversation header, for gateways that route by session |

After editing `.env`, run `docker compose up -d`.

## Using it

**Viewer.** The start page lists the samples in quarantine and past runs. Click a sample to
analyse it, or paste a SHA256 to download it from MalwareBazaar first. Click a past run to replay
it. A replay can be paused, started again from the beginning, and played at 1, 4 or 16 times the
recorded speed. The interface switches between Traditional Chinese and English at any time. The language the
model writes the report in is chosen before a run starts. Switching the interface afterwards does
not translate what the model wrote, and the report says so.

**A sample of your own.** Put it in a zip protected with the password `infected`, with nothing else
in the archive, and copy that into quarantine. It then appears in the sample list on the start
page, and a click starts the analysis. A sample you received as such a zip can be copied as it is.

```bash
7z a -tzip -pinfected sample.zip <sample file>
docker compose cp sample.zip app:/inbox/
```

**Command line.**

```bash
# One analysis; the second argument is the report language, zh or en
docker compose exec app python3 -m perseus.pipeline fixture-x64 en

# Census: recent samples of a family through the deterministic stages only, table written to runs/
docker compose exec app python3 -m perseus.census Mirai 30

# Export a finished run as a STIX 2.1 bundle
docker compose exec -T app python3 -m perseus.stix <run id> > report.stix.json

# Call a worker tool directly. The client is part of the app's side, so it is run from the app container
docker compose exec app python3 -m perseus.client extract_config '{"sha256":"<sha256>"}'
docker compose exec app python3 -m perseus.client isolation
```

In Git Bash on Windows, run `export MSYS_NO_PATHCONV=1` first so that paths beginning with `/` are
passed through unchanged.

## Tests

The tests are run with pytest. There are three kinds, told apart by what they need, and each kind
has one command:

```bash
# Tests that need nothing but Python: from a checkout, with the packages the app image uses
python -m pip install --no-deps -r docker/requirements.txt
python -m pytest

# The worker's side: storage format, isolation checks, intake limits, the time limits for rules
# and Ghidra, the names of system calls. Needs the worker's tools, so it runs in the worker
# container. Takes about three minutes
docker compose exec worker python3 -m pytest tests/worker

# The app's side, and end to end with a scripted stand-in for the model: worker, Ghidra, tools,
# verification. Needs both containers and the test fixtures from Quick start
docker compose exec app python3 -m pytest tests/app
```

A test that needs the worker's tools is marked `worker`, one that needs both containers `e2e`, and
`pyproject.toml` leaves both out unless asked. Each image sets `PYTEST_ADDOPTS` so that its own kind
runs there together with the plain tests of its side. Add `-k fixture-x64` to the last command to
run the end-to-end tests on one fixture instead of all five.

No test calls a model: the end-to-end tests put a scripted one in its place. Run logs of the tests
go to a temporary folder and not to `runs/`. The benign fixtures are taken into the worker's cache
and analysed there, like any sample picked in the viewer.

The viewer has a check of its own, which needs Chrome or Chromium and nothing else. It serves the
viewer with two recorded runs of the test fixture, works the page in the headless browser and
compares what every pane shows with recordings kept in `tests/viewer/expected/`. Where no browser is
found it is skipped. `tests/viewer/README.md` says how to renew the recordings after an intended
change.

```bash
python -m pytest tests/viewer
```

The Python code is linted and formatted with ruff, at the version `pyproject.toml` names, and the
viewer's files are formatted with Prettier (`.prettierrc.json`). CI runs both, the first of the
three commands above, and the viewer's check.

## Report format and export

The report on screen is Perseus's own layout, built around what can be checked: family and
confidence, a summary, network indicators, how the config is protected, credential strings, attack
methods, ATT&CK techniques, differences from stock Mirai and a YARA rule, each item with its
verification mark. Two parts of it follow public standards.

The model maps what it found to MITRE ATT&CK Enterprise techniques. Perseus checks every ID against
MITRE's published list (version 20.2) and shows MITRE's name for it. Whether a technique fits the
sample is the model's reading, in the same way as the role of an address.

"Export STIX 2.1" in the report pane gives the run as a STIX 2.1 bundle: the file with its SHA-256,
a malware object, an indicator for each verified C2 and scan-report receiver, the YARA rule as an
indicator, an attack pattern for each technique, a note holding the credential strings, the
relationships between them and a report object that ties them together. Only items that passed
verification are exported, and decoy addresses are left out. Bundles from a fixture run and from a
real sample pass the OASIS `stix2-validator` in strict mode and load in the `stix2` library.

"Print / PDF" beside it opens the browser's print dialog with the report laid out for paper. The
sample's name and SHA-256, the model and the run stand at the top, and the report follows with its
verification marks. Choose "Save as PDF" in the dialog to get a file.

## Tools the model can call

All of them are read-only.

| Tool | Returns |
|---|---|
| `sample_info` | CPU, packer, sizes, memory layout |
| `extract_config` | XOR key, decoded table (strings, addresses, and ports that stand in it alone), credential strings and the function that fills the table, or the reason extraction failed |
| `network_indicators` | Plaintext addresses and IPv4 addresses hard-coded as constants, with the functions that use them |
| `search_code` | Lines of decompiled code containing a substring |
| `list_functions` | Functions ranked by size, callers, XOR loops, or repeated calls to one helper. A small function that makes exactly one system call is named after it |
| `decompile` | Decompiled C of one function, with the system call behind each called function that is known to make exactly one (`known_calls`), also for calls through a pointer table |
| `strings`, `xrefs` | Strings and cross-references |
| `read_bytes` | Hexdump at an address, and the strings those bytes are part of |
| `try_decode` | XOR-decoding of a byte range with a key of 1 to 4 bytes that the model proposes. Evidence only with the key `extract_config` found, and only near the table it found |
| `check_rule` | Result of compiling a YARA rule and matching it against the sample and clean binaries, within a time limit |
| `submit_report` | Verification result for the structured report |

## Security model

Perseus performs static analysis only. Nothing in it executes a sample.

The worker container runs with:

- no network (`network_mode: none`)
- a non-root user, all capabilities dropped, `no-new-privileges`
- a read-only root filesystem and no host mounts
- a `noexec` work directory, the only place a sample exists in the clear, and only while it is
  being unpacked or imported into Ghidra. Ghidra's temporary files are kept there as well and
  removed with it, also when Ghidra is stopped, at its time limit or because the caller of the
  analysis went away
- samples and their memory images kept XOR-masked at rest, each file behind a fixed header, so
  that no file on disk starts as an executable, whatever a sample contains

The worker verifies these conditions from the inside and refuses to ingest or analyse a sample if
any of them fails. The viewer shows the result on its start page, and
`python3 -m perseus.client isolation` prints it.

Put your own samples into the inbox as a zip protected with the password `infected`, the form in
which MalwareBazaar delivers them. The worker also accepts a raw ELF file, because the test
fixtures arrive that way, but a raw sample in the inbox is a runnable file on a volume that the
networked app container mounts too, and the masking above does not cover it. The isolation checks
report such a file, also in a folder of the inbox or behind a link to it there, unless its name
starts with `fixture-`. A file or folder there that the worker cannot read fails the same check,
since it could not be looked at. So does a link to a folder: the check does not follow it, and
what lies behind it counts as not looked at. The start page says which of the two it is. That
check is a warning: it does not stop work. The check on the worker's own store of samples does
stop work, and what cannot be looked at there counts like a failure.

On the networked side, the downloader stores the encrypted archive exactly as received and never
opens it. For a sample asked for by SHA256, intake in the worker then checks that the archive
holds the file with that hash, and refuses it otherwise. Any archive in the inbox named
`<sha256>.zip` is held to its name in the same way, however it got there and whether it is asked
for by hash or picked from the list of samples. A refused archive is not deleted. It stays in
quarantine under the name it was asked for and is refused each time, and that hash cannot be
downloaded again until you remove the file by hand:

```bash
docker compose exec app rm -f /inbox/<sha256>.zip
```

The model has read-only tools and its output is never executed. The viewer listens on `127.0.0.1`
only, rejects requests with a foreign `Host` header and API requests that a browser marks as
coming from another site, and renders everything derived from a sample as text. Its
Content-Security-Policy allows scripts and styles only from the server's own files, so the page
runs nothing written inline.

The images are built from base images pinned by digest, the one that builds the test fixtures
included. The Python packages are pinned to exact versions, without hashes, and the two font
packages to exact versions with install scripts switched off.

What this does not cover:

- A kernel or container-runtime escape. Containers are not a virtual machine boundary. For
  hostile or unknown samples beyond commodity IoT malware, run the whole stack inside a dedicated
  VM.
- Dynamic analysis. Do not adapt this setup to execute samples.
- Confidentiality towards the model provider. Decompiled code and strings are sent to the endpoint
  you configure. Use a self-hosted model for samples that must not leave your network.
- A reproducible worker image. The packages it installs with apt (Ghidra, UPX, 7-Zip, YARA,
  pytest) are not pinned: they are whatever Kali's rolling repository holds on the day that layer
  is built. The compilers in the fixture image are not pinned either.

## Status and limitations

Measured on 30 recent MalwareBazaar samples whose signature is Mirai, covering ARM, MIPS, x86,
x86-64, PowerPC, SPARC, SuperH and m68k:

- All 30 were identified and decompiled. None was packed, so UPX handling has so far been
  exercised only on the test fixtures.
- 7 had an XOR-encrypted config table, which the deterministic extractor decoded. They were one
  variant built for seven CPUs, and its table holds no C2 address.
- 23 store their strings unencrypted. For these the extractor has nothing to decode and the model
  works from plaintext strings and hard-coded addresses.

Known limits:

- Only single-byte XOR tables are decoded automatically. Variants using multi-byte keys, RC4 or
  ChaCha20 are reported with the observed algorithm and left undecoded. Strings the model decodes
  itself, with any key other than the one the extractor found or from bytes away from the table it
  found, are not accepted in a report.
- Within 2048 bytes of the table a decoding counts as evidence whatever the bytes are. Bytes there
  that belong to no entry can still decode to a string of two characters by chance, and a report
  that cites such a string passes.
- When the XOR key is itself a printable character (stock Mirai's 0x22 is the double quote), that
  character is stored as a zero byte, and a zero byte also ends a string. A decoded string that
  contains the character can therefore come out in pieces, and a piece then passes for a value of
  its own. The extractor avoids this where a code reference marks the start of an entry, and its
  result carries a note. `try_decode` always splits there and says so in its result.
- Only ELF samples and only UPX are handled. A sample larger than 50 MB, or one that unpacks to
  more than 200 MB, is refused.
- A YARA rule has two minutes in all to scan the sample and the clean binaries. One that does not
  finish is rejected, since it was not shown to be free of false positives.
- A YARA rule is tested for what it does, and its text is the model's. One alternative of its
  condition matching the sample is enough to pass, so a rule can carry further strings or
  conditions that the sample does not contain and that would match unrelated files. The clean
  binaries are all Linux executables. Host names in the rule text are not checked. Read a rule
  before deploying it.
- For a packed sample the rule is tested against the unpacked image. A rule written from the
  configuration table does not match the packed file as it was submitted, and that file is the one
  the STIX export names by its SHA-256.
- Verification proves that a value is present in the binary. It does not prove the role the model
  assigns to it, for example which of two addresses is the C2 and which is a decoy. Treat role
  assignments as the model's reading of the code and check the cited function.
- A system call is named only where that is certain: for a small function that makes exactly one
  known call, on 32-bit ARM, MIPS (o32), x86, PowerPC, SPARC, SuperH and m68k, and on x86-64. Other
  CPUs get no names, and neither does a function the rule does not fit, so a call that is not named
  may still be made. The name is the system call's, which is not always the libc function's: a
  function that closes a file stream is named `close` as well.
- A port that stands alone in the table is given to the C2 or to the scan-report receiver by the
  order in which the two are stored, as in stock Mirai. A fork that stores them the other way
  round gets them swapped, and the report says that the port was assigned by order. On PowerPC the
  extractor finds no such ports, because the disassembler records no reference to them there.
- An ATT&CK ID is checked to exist. That the technique describes the sample is not checked.
- In free text only IPv4 addresses are checked, and only in their plain form: one written as
  `203.0.113[.]7` or with spaces in it is not recognised. A host name the model writes into the
  summary is not checked either.
- The STIX export carries the SHA-256 only, and no MD5 or SHA-1.
- Results depend on the model. The playbook budgets about 12 tool calls per run. A run that makes
  three times as many tool calls as it has turns, 90 by default, is ended there and shows what the
  extractor found.

## Responsible use

This is a tool for defensive research and teaching. It ships no malware. You are responsible for
obtaining samples lawfully and for handling them according to the rules of your organisation and
network. Indicators in a report describe the sample analysed and can be stale or shared with
unrelated hosts, so confirm them before acting on them.

## Third-party software

The container images install Ghidra (Apache-2.0), UPX (GPL-2.0-or-later), 7-Zip (LGPL), YARA
(BSD-3-Clause), the OpenAI Python SDK (Apache-2.0) and pytest (MIT) at build time. None of them is
distributed in this repository. Samples are fetched from [MalwareBazaar](https://bazaar.abuse.ch/)
under its terms of use.

The viewer's typefaces (Chakra Petch and JetBrains Mono, both under the SIL Open Font License 1.1)
are also fetched at build time and served by the app itself, so the page loads nothing from outside
while it is open.

`perseus/attack.json` lists the technique IDs and names of MITRE ATT&CK Enterprise 20.2, taken from
MITRE's published STIX data. © 2026 The MITRE Corporation. This work is reproduced and distributed
with the permission of The MITRE Corporation. The licence is in
[`perseus/attack.LICENSE.txt`](perseus/attack.LICENSE.txt).

## Background

Perseus began as a rework of an AIS3 2026 project that tried to reverse-engineer arbitrary malware
with a fixed multi-stage pipeline. Review feedback was that the scope was too broad, so this
version covers one family and replaces model-checks-model validation with checks against tool
output.

## License

[MIT](LICENSE)
