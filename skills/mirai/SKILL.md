---
name: mirai-analysis
description: Static analysis playbook for Linux ELF samples of the Mirai IoT botnet family and its forks. Use when a sample is suspected to be Mirai, to extract its config (C2, scan receiver, credentials), list its attack methods, and write a detection rule.
---

# Mirai analysis playbook

Mirai is an IoT botnet whose source leaked in 2016; most IoT bots since are forks of it. A bot scans
for devices with default telnet credentials, reports them, takes commands from a command-and-control
(C2) server and launches DDoS attacks. Samples are static, stripped ELF files for many CPUs, so
functions have names like `FUN_00401276`; the tools take that name or the hex address. See
`reference.md` for the stock layout.

What an analyst wants from a sample: the C2 address and port, the scan-report receiver, the
credential list, the attack methods, how it differs from stock Mirai, and a detection rule.

## Procedure

Work in this order. You have a budget of about 12 tool calls: people are watching the analysis
live, so do not re-derive what a tool has already told you, and do not chase a question for more
than two or three calls. Report what you could not establish instead.

1. `sample_info`: note the CPU and whether it was packed.
2. `extract_config`: the deterministic extractor. If `found` is true you now have the XOR key and
   the decoded table. The C2 is a `domain` or `ipv4` entry with a `port`. In stock Mirai the first
   such entry is the C2 and the second is the scan-report receiver.
   Many forks keep no address in the table, only ports: entries of kind `port`, listed in the order
   they are stored. Take them in that order: the first is the C2's port and the second the
   scan-report receiver's. The addresses are then elsewhere. Call `network_indicators`: it lists plaintext addresses and IPv4 addresses hard-coded
   as constants, with the function that uses each. Then `decompile` those functions and decide by
   the rules under "Which address is which" below.
3. Confirm the structure with one look at the code, do not rely on strings alone. `extract_config`
   already names `table_init_function` (the function that fills the table by calling one helper
   dozens of times) and `credential_functions`. `decompile` the table function once and check that
   it matches. That is enough; you do not need to find the XOR routine as well.
   If those fields are missing, `list_functions` with `sort: repeat` finds the same functions.
4. Credentials: use `credential_strings` from `extract_config` as they are.
5. Attack methods: report a method only with evidence you already have: a decoded string tied to
   it (for example `TSource Engine Query` means the Valve Source Engine flood). Do not go hunting
   through the code for attack functions. An empty list is better than a guess.
6. ATT&CK: in `mitre_attack`, list the techniques from the table in the reference that your tool
   results show, each with one sentence of evidence. Take the IDs from that table; an ID MITRE does
   not list is rejected. Leave out a technique you have no evidence for.
7. Detection rule: write a YARA rule from bytes that really are in the file. The table is stored
   encrypted, so use `read_bytes` at an entry's `addr` and put those stored bytes in a hex string.
   Add the ELF magic check `uint32(0) == 0x464c457f`. Run `check_rule` and fix the rule until it
   compiles, matches the sample and has no false positives. Keep the condition cheap: a rule that
   does not finish scanning within the time limit is rejected.
8. `submit_report`.

## Which address is which

A report has three places for an address, and "it is in the sample" is not enough to choose one.

- `c2`: where the bot takes its commands from. One address, rarely two.
- `scan_receiver`: where the scanner reports the devices it found. It is the address used inside
  the function that registers the credentials, and its port is the table's second `port` entry.
- `decoy_addresses`: every other address the sample holds that is not where commands come from.

**Stock Mirai plants a fake C2, and most forks keep the trick.** Look for both halves:

1. Early in `main`, before it calls the table function, a socket address is filled in: family `2`,
   a port and an address constant. In stock Mirai this is the FAKE address.
2. A small function, which `main` calls through a pointer just before it connects, writes the SAME
   socket address again: it unlocks a table entry, turns a plaintext string into an address (or
   resolves a domain from the table), reads a two-byte port from the table and stores both. That
   one is the REAL C2. `network_indicators` shows this function as a user of the plaintext address,
   and a `port` entry in the table is its other half.

If you find both, the address the small function writes is the C2, with the table's first `port`
entry as its port, and the address `main` wrote first goes under `decoy_addresses`. If the small
function does not exist and the table holds no `port` entry, the address in `main` is the C2.

Do not work the ports out again from the number a function passes when it reads the table. That
number is an entry's id, not its position in the list, and matching the two takes more calls than
you have. The stored order is the rule: first `port` entry for the C2, second for the scan-report
receiver. Say in `evidence` that the port is assigned by stock order.

More rules:

- Say what the code does with an address only as far as you can see it. A `decompile` result lists
  `known_calls`: the one system call that a small function it calls makes, also when the call goes
  through a `PTR_FUN_...` pointer. Write "connects", "binds", "sends" or "receives" only if
  `known_calls` or the code itself shows that call. If the function is not named there, write that
  the address is passed to it, and do not name the call. Not every call can be named: one that is
  missing from `known_calls` may still be made.
- An address the bot only sends to is not shown to be a C2. A C2 is read from: look for a receive
  after the connect, or a loop that handles commands. A sample can contact many addresses to hide
  the one that matters. Addresses in the documentation ranges (`192.0.2.x`, `198.51.100.x`,
  `203.0.113.x`), addresses no function uses, and requests that carry a marker such as `decoy` are
  decoys.
- If nothing is read from any address, say that no command channel was found, give the best
  candidate with `confidence: low`, and list the others as decoys with what is sent to each.
- Every address the code uses goes into exactly one of the three lists. Do not leave one out, and
  do not call the same address a C2 in one field and a decoy in another, the summary included.
- `8.8.8.8` and similar are DNS resolvers. Leave them out.

Say in `evidence` which function convinced you.

## When `extract_config` finds nothing

- It says the strings are **plaintext**: the sample does not encrypt its config. This is common.
  Use `network_indicators` for the addresses and `strings` for the rest, then decide which address
  is the C2 by the rules under "Which address is which". It may be a different family (for example
  Gafgyt); say so if it is.
- Otherwise the variant changed the cipher. Find the decoding routine yourself:
  `list_functions sort: xor`, `decompile` candidates, look for the key constant and the data it is
  applied to, then test your hypothesis with `try_decode`. A correct key gives readable strings.
  Strings decoded this way cannot go in the report: a decoding counts as evidence only with the
  key that `extract_config` found (`key_confirmed` in the result), and only for bytes near the
  table it found (the result says `not_evidence` otherwise). Describe the cipher and the key in
  `encryption` and leave the strings out.
- If you see the constant `expand 32-byte k` it is ChaCha20; a 256-step swap loop is RC4. These
  cannot be decoded with the tools here. Report the algorithm you observed and state that the
  config could not be decrypted statically. Do not guess a C2.

## When it is not Mirai

No table, no credential list, none of the usual strings: report `family: not-mirai` or `unknown`,
explain what you saw, and leave the config fields empty.
