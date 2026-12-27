"""The names of system calls: the kernel's numbers on each CPU, which function gets a name and which
gets none, and where the tools give the names: beside the decompiled code, never in it."""

import json
import shutil
from types import SimpleNamespace

import pytest

from perseus.worker import ToolError, dump, ghidra, isolation, storage, tools
from perseus.worker.storage import seal
from perseus.worker.syscalls import SMALL, SOCKET_CALLS, TABLES, WRAPPER, names

from .conftest import INBOX

MIPS, X86, ARM = "MIPS:BE:32:default", "x86:LE:32:default", "ARM:LE:32:v8"


def fn(instructions: int = 20, callees=(), **more) -> dict:
    """A function as the dump holds it."""
    return {"size": 4 * instructions, "instructions": instructions, "thunk": False, "callees": list(callees), **more}


def trap(f: int, nr=None, arg=None) -> dict:
    return {"fn": f, "addr": f + 8} | ({"nr": nr} if nr is not None else {}) | ({"arg": arg} if arg is not None else {})


def call(f: int, to: int, arg=None) -> dict:
    return {"fn": f, "addr": f + 8, "to": to} | ({"arg": arg} if arg is not None else {})


def named(funcs: dict, traps=(), calls=(), arch: str = MIPS) -> dict:
    return names(arch, funcs, {"traps": list(traps), "calls": list(calls)})


@pytest.mark.parametrize(
    "cpu, number, name",
    [
        ("MIPS:32", 4170, "connect"),  # the case this began with: 4169 is bind
        ("MIPS:32", 4169, "bind"),
        ("MIPS:32", 4183, "socket"),
        ("MIPS:32", 4006, "close"),
        ("MIPS:32", 4220, "fcntl"),  # fcntl64
        ("ARM:32", 283, "connect"),
        ("ARM:32", 0x900000 + 283, "connect"),  # the old ABI, as the swi instruction has it
        ("ARM:32", 0x900000 + 102, "socketcall"),
        ("x86:32", 102, "socketcall"),
        ("x86:32", 142, "select"),  # _newselect
        ("x86:32", 362, "connect"),
        ("x86:64", 42, "connect"),
        ("x86:64", 59, "execve"),
        ("PowerPC:32", 328, "connect"),
        ("sparc:32", 98, "connect"),
        ("sparc:32", 206, "socketcall"),
        ("SuperH4:32", 342, "connect"),
        ("68000:32", 359, "connect"),
    ],
)
def test_numbers_are_the_kernels(cpu, number, name):
    assert TABLES[cpu][number] == name


def test_new_arm_abi_has_no_socketcall_and_the_kinds_of_socket_call_are_those_of_net_h():
    assert 102 not in TABLES["ARM:32"]
    assert [SOCKET_CALLS[kind] for kind in (1, 2, 3, 18)] == ["socket", "bind", "connect", "accept4"]


def test_wrapper_is_named_after_the_one_call_it_makes():
    funcs = {0x100: fn(callees=[0x900]), 0x200: fn(), 0x900: fn()}  # 0x900 sets errno and asks the kernel nothing
    traps = [trap(0x100, 4170, "param"), trap(0x200, 4006), trap(0x200, 4006)]
    assert named(funcs, traps) == {0x100: "connect", 0x200: "close"}


@pytest.mark.parametrize(
    "traps",
    [
        [trap(0x100, 4170), trap(0x100, 4169)],  # two different calls
        [trap(0x100, 4170), trap(0x100)],  # one of them with a number that is not certain
        [trap(0x100, 4999)],  # a call this module has no name for
        [trap(0x100, 4102, 99)],  # socketcall of a kind that does not exist
        [trap(0x100, 4102)],  # and of a kind that is not known
    ],
    ids=["two calls", "uncertain", "no name", "no such kind", "kind not known"],
)
def test_no_name_unless_every_call_is_known_and_they_are_one(traps):
    assert named({0x100: fn()}, traps) == {}


def test_no_name_when_something_it_calls_may_ask_the_kernel_too():
    """By a call or by a jump, further down, or where nobody can follow."""
    wrapper = [trap(0x100, 4170, "param")]
    assert named({0x100: fn(callees=[0x200]), 0x200: fn()}, wrapper + [trap(0x200, 4004)]) == {0x200: "write"}
    assert named({0x100: fn(jumps=[0x200]), 0x200: fn()}, wrapper + [trap(0x200, 4004)]) == {0x200: "write"}
    deeper = {0x100: fn(callees=[0x200]), 0x200: fn(callees=[0x300]), 0x300: fn()}
    assert 0x100 not in named(deeper, wrapper + [trap(0x300, 4004)])
    assert named({0x100: fn(callees=[0x200]), 0x200: fn(unresolved=True)}, wrapper) == {}
    assert named({0x100: fn(unresolved=True)}, wrapper) == {}
    assert named({0x100: fn(callees=[0x200])}, wrapper) == {}  # 0x200 is no function of the program


def test_functions_that_call_each_other_and_ask_nothing_do_not_stand_in_the_way():
    funcs = {0x100: fn(callees=[0x200]), 0x200: fn(callees=[0x300]), 0x300: fn(callees=[0x200])}
    assert named(funcs, [trap(0x100, 4170, "param")]) == {0x100: "connect"}


def test_number_handed_to_a_function_that_passes_it_to_the_kernel():
    """libc's syscall(): the caller is the wrapper. Also through a function that only hands its own
    parameter on, and through a thunk. The functions in between get no name."""
    funcs = {
        0x100: fn(),  # v0 = a0; syscall
        0x200: fn(callees=[0x100]),  # jumps to 0x100 with its parameter untouched
        0x300: {**fn(1), "thunk": True, "thunk_of": 0x200},
        0x400: fn(callees=[0x200, 0x900]),
        0x500: fn(callees=[0x300]),
        0x600: fn(callees=[0x100]),
        0x700: fn(callees=[0x100]),
        0x900: fn(),
    }
    calls = [
        call(0x200, 0x100, "param"),
        call(0x400, 0x200, 4170),
        call(0x500, 0x300, 4006),
        call(0x600, 0x100),  # with a number nobody could tell
        call(0x700, 0x100, 4102),  # socketcall, and the kind is its second argument
    ]
    assert named(funcs, [trap(0x100, "param")], calls) == {0x400: "connect", 0x500: "close"}


def test_kind_of_socket_call_handed_to_a_function_that_passes_it_to_socketcall():
    """uClibc's __socketcall() on the CPUs that have no socket calls of their own."""
    funcs = {0x100: fn(callees=[0x900]), 0x200: fn(callees=[0x100]), 0x300: fn(callees=[0x100]), 0x900: fn()}
    found = named(funcs, [trap(0x100, 102, "param")], [call(0x200, 0x100, 3), call(0x300, 0x100, 2)], X86)
    assert found == {0x200: "connect", 0x300: "bind"}
    assert named({0x100: fn()}, [trap(0x100, 102, 3)], arch=X86) == {0x100: "connect"}  # glibc: both in one place


def test_function_that_passes_its_parameter_on_and_does_more_is_not_trusted():
    funcs = {0x100: fn(), 0x200: fn(callees=[0x100])}
    assert named(funcs, [trap(0x100, "param"), trap(0x100, 4004)], [call(0x200, 0x100, 4170)]) == {}
    assert named({0x100: fn(callees=[0x100])}, [], [call(0x100, 0x100, "param")]) == {}  # hands it to itself


def test_fcntl_after_a_call_that_returns_a_descriptor_does_not_count():
    """musl's socket(): the wrapper sets the flags an old kernel refused. Only where the call is what
    the function does first, with its own argument."""
    socket, fcntl = trap(0x100, 4183, "param"), trap(0x100, 4220)
    assert named({0x100: fn(77)}, [socket, trap(0x100, 4183), fcntl, fcntl]) == {0x100: "socket"}
    assert named({0x100: fn()}, [trap(0x100, 4005), fcntl]) == {}  # opens somewhere in the middle
    assert named({0x100: fn()}, [trap(0x100, 4003, "param"), fcntl]) == {}  # read makes no descriptor
    assert named({0x100: fn()}, [socket, fcntl, trap(0x100, 4006)]) == {}  # and closes it again


def test_long_function_is_no_thin_wrapper():
    """A wrapper by its shape may be longer than a function that makes its call somewhere in the middle."""
    own, somewhere = [trap(0x100, 4054, "param"), trap(0x100, 4054)], [trap(0x100, 4219)]
    assert named({0x100: fn(WRAPPER)}, own) == {0x100: "ioctl"} and named({0x100: fn(WRAPPER + 1)}, own) == {}
    assert named({0x100: fn(SMALL)}, somewhere) == {0x100: "getdents"}
    assert named({0x100: fn(SMALL + 1)}, somewhere) == {}  # musl's readdir()


def test_arm_old_abi_and_the_kernels_helpers():
    """The helpers at the top of memory, which libc calls to reach errno, are no system call."""
    funcs = {0x100: fn(callees=[0x200]), 0x200: {**fn(2), "thunk": True, "thunk_of": 0xFFFF0FE0}, 0x300: fn()}
    traps = [trap(0x100, 283, "param"), trap(0x300, 0x900000 + 283, "param")]
    assert named(funcs, traps, arch=ARM) == {0x100: "connect", 0x300: "connect"}
    assert named(funcs, [trap(0x100, 4170, "param")]) == {}  # on any other CPU that address is a place outside
    funcs[0x200] = {**fn(2), "thunk": True}  # a thunk that leads nobody knows where
    assert 0x100 not in named(funcs, traps, arch=ARM)


def test_cpu_without_a_table_gets_no_names():
    assert named({0x100: fn()}, [trap(0x100, 42, "param")], arch="x86:LE:64:default") == {0x100: "connect"}
    assert named({0x100: fn()}, [trap(0x100, 42, "param")], arch="AARCH64:LE:64:v8A") == {}
    assert named({0x100: fn()}, [trap(0x100, 4170, "param")], arch="MIPS:BE:64:64-32addr") == {}


# ---- the tools: names beside the code ----------------------------------------------------------

CODE = (
    "void FUN_00003000(int param_1)\n{\n  (*(code *)PTR_FUN_00004000)(param_1,&local_18,0x10);\n"
    "  (*(code *)PTR_FUN_00004008)(param_1);\n  FUN_00002000(1);\n  thunk_FUN_00002000();\n  FUN_00003000(0);\n}\n"
)


@pytest.fixture(params=["big", "little"])
def wrapped(request, folders) -> SimpleNamespace:
    """A made-up analysed sample: 0x2000 is connect, and 0x3000 calls it through a pointer slot at
    0x4000, by its own name and through a thunk. The slot at 0x4008 runs past the end of the image."""
    sha = "2" * 64
    mem = (0x2000).to_bytes(4, request.param) + bytes(4) + b"\x00\x00"
    (folders.cache / sha).mkdir()
    (folders.cache / sha / "meta.json").write_text("{}")
    (folders.cache / sha / "mem.dat").write_bytes(seal(mem))
    functions = [
        {"addr": 0x2000, "name": "FUN_00002000", "callers": [0x3000], "c": "void FUN_00002000(void)\n{\n}\n", **fn()},
        {"addr": 0x3000, "name": "FUN_00003000", "callers": [], "c": CODE, **fn(callees=[0x2000])},
    ]
    (folders.cache / sha / "dump.json").write_text(
        json.dumps(
            {
                "version": dump.FORMAT,
                "arch": f"MIPS:{'BE' if request.param == 'big' else 'LE'}:32:default",
                "big_endian": request.param == "big",
                "blocks": [{"name": "got", "start": 0x4000, "size": len(mem), "off": 0, "w": True, "x": False}],
                "syscalls": {"traps": [trap(0x2000, 4170, "param")], "calls": []},
                "functions": functions,
                "data_refs": {},
                "strings": [],
            }
        )
    )
    return SimpleNamespace(at={"sha256": sha})


def test_decompile_names_the_calls_beside_the_code_and_leaves_the_code_alone(wrapped, quiet):
    shown = tools.t_decompile({**wrapped.at, "addr": "0x3000"}, quiet)
    assert shown["code"] == CODE, "the decompiled code is evidence and must come as the decompiler wrote it"
    assert shown["known_calls"] == [
        {"written": written, "function": "0x2000", "is": "connect"}
        for written in ("PTR_FUN_00004000", "FUN_00002000", "thunk_FUN_00002000")
    ]
    itself = tools.t_decompile({**wrapped.at, "addr": "0x2000"}, quiet)
    assert itself["is"] == "connect" and "known_calls" not in itself and "is" not in shown


def test_list_of_functions_says_which_one_is_a_system_call(wrapped, quiet):
    rows = tools.t_list_functions({**wrapped.at, "sort": "addr"}, quiet)["functions"]
    assert [(r["addr"], r.get("is")) for r in rows] == [("0x2000", "connect"), ("0x3000", None)]


def test_dump_from_before_the_names_has_none(made, quiet):
    assert not {"is", "known_calls"} & set(tools.t_decompile({**made.at, "addr": "0x2000"}, quiet))
    assert "is" not in tools.t_list_functions(made.at, quiet)["functions"][0]


def test_dump_of_an_older_format_is_made_again_by_analyze(made, quiet, monkeypatch):
    """Once: the new one is then the sample's analysis, like any other."""
    made_again = []

    def fake_ghidra(d, emit):
        made_again.append(d)
        old = json.loads((d / "dump.json").read_text())
        (d / "dump.json").write_text(json.dumps({**old, "version": dump.FORMAT}))

    monkeypatch.setattr(ghidra, "run", fake_ghidra)
    monkeypatch.setattr(isolation, "require", lambda: None)
    assert dump.load(made.at).version < dump.FORMAT
    assert not tools.t_analyze(made.at, quiet)["cached"] and len(made_again) == 1
    assert dump.load(made.at).version == dump.FORMAT, "the older dump stayed in memory"
    assert tools.t_analyze(made.at, quiet)["cached"] and len(made_again) == 1


def test_older_dump_stays_if_ghidra_fails(made, quiet, monkeypatch):
    def failing(d, emit):
        raise ToolError("Ghidra timed out")

    monkeypatch.setattr(ghidra, "run", failing)
    monkeypatch.setattr(isolation, "require", lambda: None)
    with pytest.raises(ToolError):
        tools.t_analyze(made.at, quiet)
    assert tools.t_decompile({**made.at, "addr": "0x2000"}, quiet)["function"] == "0x2000"


# ---- Ghidra on the benign fixtures ---------------------------------------------------------------

# A few numbers by hand from the kernel's tables, and how each fixture's compiler loads one right
# before the trap. Both apart from the module under test.
KERNEL = {
    "x86:LE:64:default": {"read": 0, "write": 1, "close": 3, "lseek": 8, "getpid": 39, "exit_group": 231},
    "ARM:LE:32:v8": {"read": 3, "write": 4, "close": 6, "lseek": 19, "getpid": 20, "getdents": 217},
    "MIPS:BE:32:default": {"read": 4003, "write": 4004, "close": 4006, "getpid": 4020, "getdents": 4219},
}
LOADED = {
    "x86:LE:64:default": lambda n: b"\xb8" + n.to_bytes(4, "little"),  # mov eax, n
    "ARM:LE:32:v8": lambda n: (0xE3A07000 | n).to_bytes(4, "little"),  # mov r7, #n
    "MIPS:BE:32:default": lambda n: (0x24020000 | n).to_bytes(4, "big"),  # li v0, n
}
TRAP = {
    "x86:LE:64:default": b"\x0f\x05",
    "ARM:LE:32:v8": (0xEF000000).to_bytes(4, "little"),
    "MIPS:BE:32:default": (0x0000000C).to_bytes(4, "big"),
}
WANTED = {
    "fixture-x64": {"lseek"},
    "fixture-arm": {"read", "write", "close"},
    "fixture-mips-key54": {"read", "write", "close"},
}


@pytest.fixture(scope="module", params=sorted(WANTED))
def analysed(request, tmp_path_factory) -> SimpleNamespace:
    """One of the benign fixtures, taken in and analysed by Ghidra in folders of its own. Once for
    each: it takes most of a minute."""
    source = INBOX / request.param
    if not source.is_file():
        pytest.skip(f"{request.param} is not in the inbox: build the fixtures first, see Quick start in the README")
    root = tmp_path_factory.mktemp("syscalls")
    with pytest.MonkeyPatch.context() as patched:
        for name in ("inbox", "cache", "work"):
            (root / name).mkdir()
            patched.setattr(storage, name.upper(), root / name)
        patched.setattr(dump, "_loaded", {})
        patched.setattr(isolation, "_cache", (0.0, []))
        shutil.copyfile(source, root / "inbox" / source.name)
        sha = tools.t_ingest({"name": source.name}, lambda info: None)["sha256"]
        tools.t_analyze({"sha256": sha}, lambda info: None)
        return SimpleNamespace(name=request.param, dump=dump.Dump(root / "cache" / sha))


@pytest.mark.worker
def test_libc_wrappers_of_a_fixture_get_the_right_names(analysed):
    """Each named function that the table above knows loads that very number and traps."""
    d = analysed.dump
    assert d.version == dump.FORMAT
    assert WANTED[analysed.name] <= set(d.named.values()), sorted(d.named.values())
    checked = 0
    for addr, name in d.named.items():
        if name in KERNEL[d.arch]:
            code = d.read(addr, d.funcs[addr]["size"])
            at = code.find(LOADED[d.arch](KERNEL[d.arch][name]))
            assert 0 <= at < code.find(TRAP[d.arch], at), f"{name} at {addr:#x} does not load {KERNEL[d.arch][name]}"
            checked += 1
    assert checked >= len(WANTED[analysed.name])


@pytest.mark.worker
def test_callers_of_a_named_wrapper_are_told_which_call_it_is(analysed):
    d = analysed.dump
    told = 0
    for f in d.funcs.values():
        known = d.known_calls(f.get("c") or "", f["addr"])
        assert all(k["written"] in f["c"] and d.named[int(k["function"], 16)] == k["is"] for k in known), known
        told += bool(known)
    assert told or not any(d.funcs[addr]["callers"] for addr in d.named), "a named wrapper has callers, none was told"
