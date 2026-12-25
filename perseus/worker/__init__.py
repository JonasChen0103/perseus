"""Worker: the only process that touches sample bytes. No network. JSON lines over a Unix socket.

Request : {"tool": name, "args": {...}}
Response: zero or more {"progress": text} lines, then
          {"ok": true, "result": ...}  or  {"ok": false, "error": text}

Every tool is read-only with respect to the sample: nothing here executes it.

One module to a job:
  storage    where samples are kept and in what form: masked, behind a header, written whole
  isolation  checks from the inside that this process is confined; work stops when one fails
  intake     from a file in the inbox to an identified, unpacked sample in the store
  ghidra     runs Ghidra headless on a stored sample and keeps what it exports
  dump       one analysed sample in memory: Ghidra's export and the memory image
  mirai      the deterministic extractor of the config table
  syscalls   which system call a small libc wrapper makes: the kernel's numbers, and when a name is certain
  indicators addresses outside that table: plaintext strings and constants in code
  rules      a YARA rule tried on the sample and on clean files, within a time limit
  tools      one handler for each tool name of the protocol
  server     the socket server; python3 -m perseus.worker starts it
"""


class ToolError(Exception):
    """Bad request or expected failure; the message goes back to the caller as-is."""
