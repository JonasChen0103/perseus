"""Addresses that are not in the encrypted table: plaintext strings, and IPv4 addresses a fork
hard-codes as a 32-bit constant (INET_ADDR). Every item really is in the binary; which one is
the C2, and which is a decoy, is for the model to work out from the code."""

from __future__ import annotations

import ipaddress
import re

from .dump import Dump, clip, hex_addr

_IPV4_TEXT = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URLISH = re.compile(
    r"https?://|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|ru|cn|cc|su|io|me|pw|tk|ws|biz|club|online|site|live)\b",
    re.I,
)
# A whole statement that stores one 32-bit constant, e.g. "local_20 = 0x8080808;"
_ASSIGN_HEX32 = re.compile(r"^[^\n=]*(=)\s*(-?)0x([0-9a-fA-F]{7,8});\s*$", re.M)
_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
# Compiler magic numbers (division by constants, PRNG multipliers) that happen to look like addresses.
_NOT_ADDRESSES = {
    0x66666667,
    0x67666666,
    0xCCCCCCCD,
    0xCDCCCCCC,
    0xAAAAAAAB,
    0xABAAAAAA,
    0x55555556,
    0x92492493,
    0x51EB851F,
    0x10624DD3,
    0x38E38E39,
    0x41C64E6D,
    0x6D4EC641,
}


def _public_ipv4(n: int) -> bool:
    ip = ipaddress.IPv4Address(n)
    return (
        1 <= n >> 24 <= 223
        and n & 0xFFFFFF not in (0, 0xFFFFFF)
        and n not in _NOT_ADDRESSES
        and not (ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local)
    )


def find(d: Dump) -> dict:
    """The addresses in an analysed sample, each with where it is and what uses it."""
    plaintext = [
        {
            "addr": hex_addr(s["addr"]),
            "value": clip(s["value"], 200),
            "used_by": [hex_addr(x) for x in d.data_refs.get(s["addr"], [])[:8]],
        }
        for s in d.strings
        if _IPV4_TEXT.search(s["value"]) or _URLISH.search(s["value"])
    ]
    constants = []
    for f in d.funcs.values():
        for m in _ASSIGN_HEX32.finditer(f.get("c") or ""):
            n = int(m.group(3), 16)
            n = -n & 0xFFFFFFFF if m.group(2) else n
            # sin_addr holds network byte order, so the integer's bytes in memory are the address.
            ip = n if d.big_endian else int.from_bytes(n.to_bytes(4, "big"), "little")
            if _public_ipv4(ip):
                item = {
                    "ip": str(ipaddress.IPv4Address(ip)),
                    "constant": f"0x{n:08x}",
                    "function": hex_addr(f["addr"]),
                    "line": clip(m.group(0).strip(), 160),
                }
                if item["ip"] in _RESOLVERS:
                    item["note"] = "well-known public DNS resolver"
                constants.append(item)
    return {"plaintext_strings": plaintext[:40], "ipv4_constants_in_code": constants[:40]}
