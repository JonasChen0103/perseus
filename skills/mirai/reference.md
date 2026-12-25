# Stock Mirai reference (2016 source)

## Config table (`table.c`)

`table_init` fills the table with `add_entry(id, encrypted_bytes, length)`. `table_key` is
`0xdeadbeef`; every byte is XORed with each of its four bytes, which equals XOR with `0x22`.
Strings are stored with their terminator, so each stored entry ends with the key byte.
Ports are two bytes in network byte order.

A fork that keeps its C2 as a plaintext address or a constant in the code often still keeps the two
ports in the table, in the same order.

Order of the first entries: C2 domain, C2 port (23), scan-report domain, scan-report port (48101),
then strings such as `listening tun0`, `/proc/`, `/exe`, `/fd`, `/maps`, `/status`,
`TSource Engine Query`, `/dev/watchdog`, `shell`, `enable`, `system`, `sh`, `/bin/busybox MIRAI`.

## The fake C2 (`main.c`)

`main` first fills the global socket address with `FAKE_CNC_ADDR` and `FAKE_CNC_PORT`. The real
address is written by `resolve_cnc_addr`, which reads the C2 domain and port from the table. `main`
reaches it only through the pointer `resolve_func`, which a `SIGTRAP` handler sets: under a debugger
the signal never arrives and the bot connects to the fake address. `establish_connection` calls
`resolve_func` if it is set, then connects.

## Scanner (`scanner.c`)

`scanner_init` calls `add_auth_entry(user, password, weight)` about 60 times. The strings are XORed
with the same key but stored without an encrypted terminator.

## Attack methods (`attack.c`)

`attack_init` registers one function per method id: 0 UDP flood, 1 VSE (Valve Source Engine query)
flood, 2 DNS water-torture, 3 SYN flood, 4 ACK flood, 5 STOMP flood, 6 GRE IP flood,
7 GRE Ethernet flood, 9 plain UDP flood, 10 HTTP flood.

## Known forks

Most forks keep the scheme and change only the key. Keys reported in public research include
`0x54` (OWARI, JOSHO), `0x62` (Miori) and `0x04` (APEP). Others replace the cipher: V3G4 uses
several XOR keys, hailBot and catDDoS use ChaCha20.

## MITRE ATT&CK techniques that often apply

Report one only when a tool result shows the behaviour named beside it.

| ID | Technique | What shows it |
|---|---|---|
| T1110.001 | Brute Force: Password Guessing | a built-in list of user names and passwords tried against other devices |
| T1078.001 | Valid Accounts: Default Accounts | those credentials are factory defaults (root, admin, vizxv, xc3511) |
| T1046 | Network Service Discovery | a scanner that probes other hosts for an open telnet port |
| T1027.013 | Obfuscated Files or Information: Encrypted/Encoded File | config strings stored XOR-encoded |
| T1140 | Deobfuscate/Decode Files or Information | a routine that decodes those strings at run time |
| T1095 | Non-Application Layer Protocol | the C2 connection is a raw TCP socket with the bot's own binary protocol |
| T1498.001 | Network Denial of Service: Direct Network Flood | UDP, SYN, ACK, GRE or VSE flood code or strings |
| T1499.002 | Endpoint Denial of Service: Service Exhaustion Flood | an HTTP flood |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | shell or busybox command strings the bot sends or runs |
| T1105 | Ingress Tool Transfer | wget or tftp commands that fetch the bot onto a new device |
| T1070.004 | Indicator Removal: File Deletion | the bot unlinks its own executable |
| T1489 | Service Stop | it kills other processes, for example whatever holds the telnet or SSH port |
