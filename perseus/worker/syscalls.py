"""Which system call a small libc wrapper makes, so that nobody has to guess.

A stripped, statically linked sample calls connect() as FUN_00055060. What its functions ask of the
kernel is recorded by ghidra_scripts/DumpProgram.java, as facts: at this trap the number is 4170,
this function hands its own first parameter to the kernel as the number, that one calls it with
4170. Here the numbers get their names, and a function gets one only when that is certain: it is
small, and one system call is all it asks of the kernel, itself or through what it calls. No name
is always an acceptable answer, and a wrong one never is.

The names are a finding of the tool, not content of the sample. The tools give them in fields of
their own, apart from the decompiled code, and a report cannot cite them.
"""

from __future__ import annotations

from collections import defaultdict

# The kernel's own numbers, from the system-call tables of Linux 6.12: for each CPU the rows of the
# calls named below, taken from
#   arch/x86/entry/syscalls/syscall_32.tbl          arch/x86/entry/syscalls/syscall_64.tbl (not x32)
#   arch/arm/tools/syscall.tbl                      arch/mips/kernel/syscalls/syscall_o32.tbl (plus 4000)
#   arch/powerpc/kernel/syscalls/syscall.tbl (32)   arch/sparc/kernel/syscalls/syscall.tbl (32)
#   arch/sh/kernel/syscalls/syscall.tbl             arch/m68k/kernel/syscalls/syscall.tbl
# A number never changes once it is given out, so a later kernel has the same ones. The calls are
# those a bot is made of: the socket calls, files and descriptors, processes, and what it hides and
# kills with. A call goes by the name a C programmer knows: _newselect is select, fcntl64 is fcntl,
# getdents64 is getdents. Any other number has no name here, and a function that makes such a call
# gets none either.
# The key is the processor and word size of Ghidra's language id. The ABIs of one CPU do not share
# numbers: MIPS n32 and n64 start at 6000 and 5000, x32 sets bit 30. A CPU that is not here
# (AArch64, RISC-V, ARC, 64-bit PowerPC, MIPS and SPARC) gets no names at all.
_NUMBERS = {
    "x86:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 7 waitpid, 10 unlink, 11 execve, 12 chdir, "
        "19 lseek, 20 getpid, 26 ptrace, 37 kill, 42 pipe, 54 ioctl, 55 fcntl, 63 dup2, 64 getppid, 66 setsid, "
        "82 select, 85 readlink, 102 socketcall, 114 wait4, 120 clone, 141 getdents, 142 select, "
        "162 nanosleep, 168 poll, 172 prctl, 190 vfork, 220 getdents, 221 fcntl, 252 exit_group, 295 openat, "
        "359 socket, 360 socketpair, 361 bind, 362 connect, 363 listen, 364 accept4, 365 getsockopt, "
        "366 setsockopt, 367 getsockname, 368 getpeername, 369 sendto, 370 sendmsg, 371 recvfrom, "
        "372 recvmsg, 373 shutdown"
    ),
    "x86:64": (
        "0 read, 1 write, 2 open, 3 close, 7 poll, 8 lseek, 16 ioctl, 22 pipe, 23 select, 33 dup2, 35 nanosleep, "
        "39 getpid, 41 socket, 42 connect, 43 accept, 44 sendto, 45 recvfrom, 46 sendmsg, 47 recvmsg, "
        "48 shutdown, 49 bind, 50 listen, 51 getsockname, 52 getpeername, 53 socketpair, 54 setsockopt, "
        "55 getsockopt, 56 clone, 57 fork, 58 vfork, 59 execve, 60 exit, 61 wait4, 62 kill, 72 fcntl, "
        "78 getdents, 80 chdir, 87 unlink, 89 readlink, 101 ptrace, 110 getppid, 112 setsid, 157 prctl, "
        "217 getdents, 231 exit_group, 257 openat, 288 accept4"
    ),
    # the numbers both ABIs have; the old one adds 0x900000 to each, see TABLES
    "ARM:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 10 unlink, 11 execve, 12 chdir, 19 lseek, 20 getpid, "
        "26 ptrace, 37 kill, 42 pipe, 54 ioctl, 55 fcntl, 63 dup2, 64 getppid, 66 setsid, 85 readlink, "
        "114 wait4, 120 clone, 141 getdents, 142 select, 162 nanosleep, 168 poll, 172 prctl, 190 vfork, "
        "217 getdents, 221 fcntl, 248 exit_group, 281 socket, 282 bind, 283 connect, 284 listen, 285 accept, "
        "286 getsockname, 287 getpeername, 288 socketpair, 289 send, 290 sendto, 291 recv, 292 recvfrom, "
        "293 shutdown, 294 setsockopt, 295 getsockopt, 296 sendmsg, 297 recvmsg, 322 openat, 366 accept4"
    ),
    "MIPS:32": (
        "4001 exit, 4002 fork, 4003 read, 4004 write, 4005 open, 4006 close, 4007 waitpid, 4010 unlink, "
        "4011 execve, 4012 chdir, 4019 lseek, 4020 getpid, 4026 ptrace, 4037 kill, 4042 pipe, 4054 ioctl, 4055 fcntl, "
        "4063 dup2, 4064 getppid, 4066 setsid, 4085 readlink, 4102 socketcall, 4114 wait4, 4120 clone, "
        "4141 getdents, 4142 select, 4166 nanosleep, 4168 accept, 4169 bind, 4170 connect, 4171 getpeername, "
        "4172 getsockname, 4173 getsockopt, 4174 listen, 4175 recv, 4176 recvfrom, 4177 recvmsg, 4178 send, "
        "4179 sendmsg, 4180 sendto, 4181 setsockopt, 4182 shutdown, 4183 socket, 4184 socketpair, 4188 poll, "
        "4192 prctl, 4219 getdents, 4220 fcntl, 4246 exit_group, 4288 openat, 4334 accept4"
    ),
    "PowerPC:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 7 waitpid, 10 unlink, 11 execve, 12 chdir, "
        "19 lseek, 20 getpid, 26 ptrace, 37 kill, 42 pipe, 54 ioctl, 55 fcntl, 63 dup2, 64 getppid, 66 setsid, "
        "82 select, 85 readlink, 102 socketcall, 114 wait4, 120 clone, 141 getdents, 142 select, "
        "162 nanosleep, 167 poll, 171 prctl, 189 vfork, 202 getdents, 204 fcntl, 234 exit_group, 286 openat, "
        "326 socket, 327 bind, 328 connect, 329 listen, 330 accept, 331 getsockname, 332 getpeername, "
        "333 socketpair, 334 send, 335 sendto, 336 recv, 337 recvfrom, 338 shutdown, 339 setsockopt, "
        "340 getsockopt, 341 sendmsg, 342 recvmsg, 344 accept4"
    ),
    "sparc:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 7 wait4, 10 unlink, 12 chdir, 19 lseek, 20 getpid, "
        "26 ptrace, 37 kill, 42 pipe, 54 ioctl, 58 readlink, 59 execve, 66 vfork, 90 dup2, 92 fcntl, "
        "93 select, 97 socket, 98 connect, 99 accept, 113 recvmsg, 114 sendmsg, 118 getsockopt, "
        "125 recvfrom, 133 sendto, 134 shutdown, 135 socketpair, 141 getpeername, 147 prctl, "
        "150 getsockname, 153 poll, 154 getdents, 155 fcntl, 174 getdents, 175 setsid, 188 exit_group, "
        "197 getppid, 206 socketcall, 212 waitpid, 217 clone, 230 select, 249 nanosleep, 284 openat, "
        "323 accept4, 353 bind, 354 listen, 355 setsockopt"
    ),
    "SuperH4:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 7 waitpid, 10 unlink, 11 execve, 12 chdir, "
        "19 lseek, 20 getpid, 26 ptrace, 37 kill, 42 pipe, 54 ioctl, 55 fcntl, 63 dup2, 64 getppid, 66 setsid, "
        "85 readlink, 102 socketcall, 114 wait4, 120 clone, 141 getdents, 142 select, 162 nanosleep, "
        "168 poll, 172 prctl, 190 vfork, 220 getdents, 221 fcntl, 252 exit_group, 295 openat, 340 socket, "
        "341 bind, 342 connect, 343 listen, 344 accept, 345 getsockname, 346 getpeername, 347 socketpair, "
        "348 send, 349 sendto, 350 recv, 351 recvfrom, 352 shutdown, 353 setsockopt, 354 getsockopt, "
        "355 sendmsg, 356 recvmsg, 358 accept4"
    ),
    "68000:32": (
        "1 exit, 2 fork, 3 read, 4 write, 5 open, 6 close, 7 waitpid, 10 unlink, 11 execve, 12 chdir, "
        "19 lseek, 20 getpid, 26 ptrace, 37 kill, 42 pipe, 54 ioctl, 55 fcntl, 63 dup2, 64 getppid, 66 setsid, "
        "82 select, 85 readlink, 102 socketcall, 114 wait4, 120 clone, 141 getdents, 142 select, "
        "162 nanosleep, 168 poll, 172 prctl, 190 vfork, 220 getdents, 239 fcntl, 247 exit_group, 288 openat, "
        "356 socket, 357 socketpair, 358 bind, 359 connect, 360 listen, 361 accept4, 362 getsockopt, "
        "363 setsockopt, 364 getsockname, 365 getpeername, 366 sendto, 367 sendmsg, 368 recvfrom, "
        "369 recvmsg, 370 shutdown"
    ),
}
TABLES: dict[str, dict[int, str]] = {
    cpu: {int(number): name for number, name in (row.split() for row in rows.split(", "))}
    for cpu, rows in _NUMBERS.items()
}
# ARM's old ABI has the number in the swi instruction, added to 0x900000, and two calls here that
# the new one dropped. DumpProgram.java gives such a number whole, so one table serves both.
TABLES["ARM:32"].update(
    {0x900000 + number: name for number, name in {**TABLES["ARM:32"], 82: "select", 102: "socketcall"}.items()}
)
# socketcall's first argument says which socket call is meant: include/uapi/linux/net.h
SOCKET_CALLS = dict(
    enumerate(
        "socket bind connect listen accept getsockname getpeername socketpair send recv sendto recvfrom "
        "shutdown setsockopt getsockopt sendmsg recvmsg accept4 recvmmsg sendmmsg".split(),
        1,
    )
)

# How many instructions a function may have and still be a thin wrapper. One that hands its own
# first argument to the call untouched (WRAPPER) is a wrapper by its shape and may be longer: musl's
# socket() on MIPS has 77, because it tries again without the flags that an old kernel refuses, its
# ioctl() 90, and uClibc's open() on SuperH 78. Anything else has to be SMALL: a function that makes
# its one call with something it worked out first, like musl's readdir() with 43 to 55, is no
# wrapper of it.
WRAPPER, SMALL = 100, 40
# A call that returns a new descriptor may be followed by fcntl on it: that is how musl sets
# close-on-exec or non-blocking where the kernel did not take the flag. The function is still a
# wrapper of that call.
_MAKES_DESCRIPTOR = {"socket", "open", "openat", "accept", "accept4"}
# ARM: the kernel keeps helper routines at fixed addresses at the top of memory, among them
# __kuser_get_tls at 0xffff0fe0, which libc calls to reach errno. They run in user mode and are no
# system call (Documentation/arch/arm/kernel_user_helpers.rst).
_ARM_HELPERS = range(0xFFFF0F60, 0xFFFF1000)
# In place of a name: the function's own first parameter is the number of the system call it makes,
# as in libc's syscall(), or the kind of socket call, as in uClibc's __socketcall().
NUMBER, KIND = object(), object()


def _asked(table: dict[int, str], nr, arg=None):
    """What one system call with this number is, and with this first argument if it is socketcall:
    a name, NUMBER or KIND where "param" stands for the calling function's own first parameter, or
    None if it cannot be told."""
    name = NUMBER if nr == "param" else table.get(nr)
    if name == "socketcall":
        return KIND if arg == "param" else SOCKET_CALLS.get(arg)
    return name


def names(arch: str, funcs: dict[int, dict], facts: dict) -> dict[int, str]:
    """The functions that are a thin wrapper of exactly one known system call, as {entry: name}.

    arch is Ghidra's language id, funcs the functions of the dump by entry address and facts its
    "syscalls": the traps into the kernel, and the calls of functions that pass their first
    parameter on to one."""
    cpu = ":".join(arch.split(":")[::2])  # "MIPS:BE:32:default" -> "MIPS:32"
    table = TABLES.get(cpu)
    if table is None:
        return {}
    traps, calls = defaultdict(list), defaultdict(list)
    for t in facts.get("traps") or []:
        traps[t["fn"]].append(t)
    for c in facts.get("calls") or []:
        calls[c["fn"]].append(c)

    def real(f: int) -> int:
        """Where a thunk leads."""
        for _ in range(8):
            if "thunk_of" not in funcs.get(f, ()):
                break
            f = funcs[f]["thunk_of"]
        return f

    def outside(f: int) -> bool:
        """True for a place that is not a function of the program, and so cannot be looked into."""
        return f not in funcs and not (cpu == "ARM:32" and f in _ARM_HELPERS)

    # A function is loud if it may ask something of the kernel, itself or through what it calls or
    # jumps to: it holds a trap or calls a function that passes its parameter to one, or it goes
    # where nobody can follow, which is a computed call or jump that Ghidra did not resolve, the
    # middle of another function, or a place outside the program.
    leads = {
        f: [*fn["callees"], *fn.get("jumps", ()), *([fn["thunk_of"]] if "thunk_of" in fn else [])]
        for f, fn in funcs.items()
    }
    loud = {
        f
        for f, fn in funcs.items()
        if traps[f]
        or calls[f]
        or fn.get("unresolved")
        or (fn["thunk"] and "thunk_of" not in fn)
        or any(outside(c) for c in leads[f])
    }
    led_from = defaultdict(list)
    for f, to in leads.items():
        for c in to:
            led_from[c].append(f)
    todo = list(loud)
    while todo:
        for f in led_from[todo.pop()]:
            if f not in loud:
                loud.add(f)
                todo.append(f)

    asks: dict[int, list] = {}

    def asked(f: int) -> list:
        """What f itself asks of the kernel: one item for each trap in it and for each call of a
        function that passes its first parameter on. An item is as _asked() gives it."""
        if f not in asks:
            asks[f] = [None]  # until it is known, for a function that passes its parameter to itself
            items = [_asked(table, t.get("nr"), t.get("arg")) for t in traps[f]]
            for c in calls[f]:
                how, arg = passes(real(c["to"])), c.get("arg")
                if how is None or arg == "param":
                    items.append(how)
                else:
                    items.append(_asked(table, arg) if how is NUMBER else SOCKET_CALLS.get(arg))
            asks[f] = items
        return asks[f]

    def alone(f: int) -> bool:
        """True if f goes nowhere unknown and calls nothing loud, the functions that it passes its
        parameter to aside: those are counted in asked()."""
        passed = {real(c["to"]) for c in calls[f]}
        return not funcs[f].get("unresolved") and not any(
            outside(c) or (c in loud and c not in passed) for c in map(real, leads[f])
        )

    def passes(f: int):
        """NUMBER or KIND if all that f asks of the kernel is one system call that f's own first
        parameter decides, else None."""
        items = asked(f) if f in funcs else []
        return items[0] if len(items) == 1 and (items[0] is NUMBER or items[0] is KIND) and alone(f) else None

    found = {}
    for f, fn in funcs.items():
        items = set(asked(f))
        if fn["thunk"] or not items or not all(isinstance(i, str) for i in items) or not alone(f):
            continue
        # the calls that f hands its own first argument to, untouched
        own = {_asked(table, t.get("nr"), t.get("arg")) for t in traps[f] if t.get("arg") == "param"}
        if len(items) == 2 and "fcntl" in items and items & own & _MAKES_DESCRIPTOR:
            items.discard("fcntl")
        if len(items) == 1 and fn.get("instructions", fn["size"]) <= (WRAPPER if items <= own else SMALL):
            found[f] = items.pop()
    return found
