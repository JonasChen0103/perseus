// Dumps what Perseus needs from an analyzed program: <outdir>/dump.json and <outdir>/mem.bin.
// Headless usage: -postScript DumpProgram.java <outdir>
import java.io.BufferedOutputStream;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.google.gson.Gson;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.util.ContextEvaluator;
import ghidra.program.util.ContextEvaluatorAdapter;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.SymbolicPropogator.Value;
import ghidra.program.util.VarnodeContext;
import ghidra.util.exception.CancelledException;

public class DumpProgram extends GhidraScript {

    // The version of what this script writes. perseus/worker/dump.py names the same number: a sample
    // whose dump has an older one is analysed again. 2 added the system calls.
    private static final int FORMAT = 2;
    private static final int MAX_BLOCK = 64 * 1024 * 1024;
    // Several segments can map the same bytes of a small file, so the blocks are limited in total too.
    private static final long MAX_IMAGE = 512L * 1024 * 1024;
    private static final int DECOMPILE_TIMEOUT_S = 30;

    // ---- system calls: the facts. perseus/worker/syscalls.py turns them into names. -------------

    // The p-code operations that are a trap into the kernel: MIPS syscall, PowerPC sc and x86
    // syscall; x86 sysenter; ARM svc and swi; x86 int; SPARC ta; SuperH trapa; m68k trap.
    private static final Set<String> TRAPS =
            Set.of("syscall", "sysenter", "software_interrupt", "swi", "sw_trap", "TrapAlways", "__m68k_trap");
    // Put where a function's first parameter is before constants are followed through it. What
    // still holds this value further down is that parameter, unchanged.
    private static final long PARAMETER = 0x5eed5eedL;

    // How one CPU makes a system call: the register that holds the number, the register that holds
    // the first argument, the register that holds a function's first parameter (null: it is on the
    // stack), the number of socketcall, whose first argument says which socket call is meant, and
    // which trap is Linux's system call: its p-code operation and the operand the instruction has
    // (none counts as 0). Another trap, like SuperH's trapa #0xff, has no number.
    private record Cpu(String number, String first, String parameter, long socketcall, String trap, long trapMin,
            long trapMax) {}

    // By processor and word size, as the language id gives them. A CPU that is not here gets no facts.
    private static final Map<String, Cpu> CPUS = Map.of(
            "MIPS:32", new Cpu("v0", "a0", "a0", 4102, "syscall", 0, Long.MAX_VALUE),
            // the old ABI has the number in the instruction, added to 0x900000; see systemCalls
            "ARM:32", new Cpu("r7", "r0", "r0", 0x900000 + 102, "software_interrupt", 0, Long.MAX_VALUE),
            "x86:32", new Cpu("EAX", "EBX", null, 102, "swi", 0x80, 0x80),
            "x86:64", new Cpu("RAX", "RDI", "RDI", -1, "syscall", 0, 0),
            "PowerPC:32", new Cpu("r0", "r3", "r3", 102, "syscall", 0, 0),
            "sparc:32", new Cpu("g1", "o0", "o0", 206, "sw_trap", 0x10, 0x10),
            "SuperH4:32", new Cpu("r3", "r4", "r4", 102, "TrapAlways", 0x10, 0x1f),
            "68000:32", new Cpu("D0", "D1", null, 102, "__m68k_trap", 0, 0));

    private boolean arm;
    private Cpu cpu;
    private Register numberReg, firstReg, parameterReg, stackReg;
    // By entry address: how many instructions a function has, the functions it jumps to without
    // calling them, and whether it goes somewhere of which nothing is known.
    private final Map<Long, Integer> lengths = new HashMap<>();
    private final Map<Long, Set<Long>> jumps = new HashMap<>();
    private final Set<Long> unresolved = new HashSet<>();

    /** The p-code operation with which an instruction traps into the kernel, or null if it does not. */
    private String trapOf(Instruction ins) {
        for (PcodeOp op : ins.getPcode()) {
            if (op.getOpcode() == PcodeOp.CALLOTHER) {
                String name = currentProgram.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
                if (TRAPS.contains(name)) {
                    return name;
                }
            }
        }
        return null;
    }

    private boolean isJumpedTo(Instruction ins) {
        for (Reference r : getReferencesTo(ins.getAddress())) {
            if (r.getReferenceType().isFlow()) {
                return true;
            }
        }
        return false;
    }

    /**
     * True if an instruction writes reg or a part of it. SPARC's %o0 and %o1 are two halves of one
     * register to Ghidra, and its save opens a new window of registers, which Ghidra does not show
     * as a write of those the old window handed its arguments in.
     */
    private boolean writes(Instruction ins, Register reg) {
        if (ins.getMnemonicString().equals("save")) {
            return true;
        }
        int low = reg.getLeastSignificantBitInBaseRegister();
        for (Object o : ins.getResultObjects()) {
            if (o instanceof Register r && r.getBaseRegister().equals(reg.getBaseRegister())
                    && r.getLeastSignificantBitInBaseRegister() < low + reg.getBitLength()
                    && low < r.getLeastSignificantBitInBaseRegister() + r.getBitLength()) {
                return true;
            }
        }
        return false;
    }

    /** The number written in an instruction, 0 if it has none. */
    private long operand(Instruction ins) {
        for (int i = 0; i < ins.getNumOperands(); i++) {
            for (Object o : ins.getOpObjects(i)) {
                if (o instanceof Scalar s) {
                    return s.getUnsignedValue();
                }
            }
        }
        return 0;
    }

    /**
     * Notes where an instruction of f goes that the list of the functions f calls does not show. To
     * jump to the entry of another function, or to run on into it, counts like a call of it. A call
     * or jump with no known destination, or to a place outside f that is no function, leaves f not
     * fully known. A trap is a computed call to Ghidra, and is counted elsewhere.
     */
    private void leaving(Function f, Instruction ins, boolean trap) {
        long entry = f.getEntryPoint().getOffset();
        boolean call = ins.getFlowType().isCall();
        if (!trap && ins.getFlowType().isComputed() && ins.getFlows().length == 0) {
            unresolved.add(entry);
        }
        List<Address> ways = new ArrayList<>(List.of(ins.getFlows()));
        if (ins.getFallThrough() != null && !ins.isInDelaySlot()) {  // there, the branch in front decides
            ways.add(ins.getFallThrough());
        }
        for (Address to : ways) {
            boolean function = getFunctionAt(to) != null;
            if (f.getBody().contains(to) || call && function && !to.equals(ins.getFallThrough())) {
                continue;
            }
            if (function) {
                jumps.computeIfAbsent(entry, k -> new TreeSet<>()).add(to.getOffset());
            } else {
                // ponytail: an end that functions share, like the error stub of glibc's wrappers in
                // assembly, lies in the middle of another function or in none, so those wrappers
                // get no name. Walk the code that is jumped to if they are wanted.
                unresolved.add(entry);
            }
        }
    }

    /**
     * The first instruction of the straight line of code that ends at x. Nothing jumps into such a
     * line, and before x it holds no branch, no call and no trap. What the constants in it come to
     * at x is therefore the same however x was reached, which is not so for a value that two
     * paths set differently before they meet.
     * ponytail: a number loaded in front of a branch that the trap comes after, as in uClibc's
     * open() on PowerPC, is not found. Showing that the load comes before the trap on every path
     * would find it.
     */
    private Instruction lineStart(Function f, Instruction x) {
        Instruction cur = x;
        while (!cur.getAddress().equals(f.getEntryPoint()) && !isJumpedTo(cur)) {
            Instruction prev = cur.getPrevious();
            if (prev == null || !cur.getAddress().equals(prev.getFallThrough()) || !prev.getFlowType().isFallthrough()
                    || prev.isInDelaySlot() || trapOf(prev) != null) {
                break;
            }
            cur = prev;
        }
        return cur;
    }

    /**
     * True if reg holds, when x is reached for the first time, what it held at the entry of f, by
     * whichever way x was reached: no instruction of f in front of x writes reg, calls or traps,
     * and nothing from elsewhere jumps in front of x. Longer than a straight line: a wrapper that
     * first looks whether it was given a third argument still hands its first one on like this.
     */
    private boolean untouched(Function f, Instruction x, Register reg) {
        Address entry = f.getEntryPoint();
        Address last = x.getAddress();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            Address at = ins.getAddress();
            if (at.compareTo(entry) < 0 || at.compareTo(last) > 0) {
                continue;
            }
            if (!at.equals(last) && (writes(ins, reg) || ins.getFlowType().isCall() || trapOf(ins) != null)) {
                return false;
            }
            for (Reference r : at.equals(entry) ? new Reference[0] : getReferencesTo(at)) {
                Address from = r.getFromAddress();
                if (r.getReferenceType().isFlow()
                        && (from.compareTo(entry) < 0 || from.compareTo(last) >= 0 || !f.getBody().contains(from))) {
                    return false;
                }
            }
        }
        return last.compareTo(entry) >= 0;
    }

    /**
     * Follows constants over the straight line from..to. If the line starts at the entry of f,
     * PARAMETER stands where f's first parameter is. With top given, on a CPU that passes
     * arguments on the stack, top[0] becomes what lies where the first argument of the call at
     * `to` is, if that is a constant. No reference is made: the program stays as it was analysed.
     */
    private SymbolicPropogator follow(Function f, Instruction from, Instruction to, Long[] top)
            throws CancelledException {
        int size = currentProgram.getDefaultPointerSize();
        long mask = size >= 8 ? -1L : (1L << (8 * size)) - 1;
        ContextEvaluator marking = new ContextEvaluatorAdapter() {
            @Override
            public boolean evaluateContextBefore(VarnodeContext context, Instruction ins) {
                // Stack locations are kept relative to the stack pointer at the start of the line.
                int stack = context.getAddressSpace(stackReg.getName(), stackReg.getBitLength());
                Instruction before = ins.getPrevious();
                if (before != null && before.getMnemonicString().equals("save")) {
                    // SPARC: the parameter is in %i0 now, and %o0 is a register of the new window
                    context.putValue(context.getRegisterVarnode(firstReg), context.createBadVarnode(), false);
                }
                if (ins.getAddress().equals(f.getEntryPoint())) {
                    // on the stack the first parameter lies above the return address
                    Varnode place = parameterReg != null ? context.getRegisterVarnode(parameterReg)
                            : context.createVarnode(size, stack, size);
                    context.putValue(place, context.createConstantVarnode(PARAMETER, place.getSize()), false);
                }
                if (top != null && ins.getAddress().equals(to.getAddress())) {
                    Varnode sp = ins.getAddress().equals(from.getAddress()) ? context.createVarnode(0, stack, size)
                            : context.getRegisterVarnodeValue(stackReg);
                    if (sp != null && sp.getSpace() == stack) {
                        // A call finds its first argument on top. A jump to a function finds the
                        // return address of its own caller there, and the argument above it.
                        boolean call = false;
                        for (PcodeOp op : ins.getPcode()) {
                            call |= op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND;
                        }
                        Varnode v = context.getValue(
                                context.createVarnode((sp.getOffset() + (call ? 0 : size)) & mask, stack, size), this);
                        if (v != null && context.isConstant(v)) {
                            top[0] = v.getOffset();
                        }
                    }
                }
                return false;
            }
        };
        SymbolicPropogator p = new SymbolicPropogator(currentProgram, true);
        p.flowConstants(from.getAddress(), new AddressSet(from.getMinAddress(), to.getMaxAddress()), marking, true,
                monitor);
        return p;
    }

    /** What following the constants came to: a number, "param" for f's own first parameter, or null. */
    private Object found(Long v) {
        return v == null ? null : v == PARAMETER ? "param" : (Object) v;
    }

    private Object found(Value v) {
        return found(v == null || v.isRegisterRelativeValue() ? null : (Long) v.getValue());
    }

    /** The first argument of the call or jump at x: a number, "param" if f hands on its own, or null. */
    private Object firstArgument(Function f, Instruction x) throws CancelledException {
        if (x.getFlowType().isConditional()) {  // some CPUs then leave out the instruction in the delay slot
            return null;
        }
        Instruction start = lineStart(f, x);
        if (parameterReg == null) {
            Long[] top = new Long[1];
            follow(f, start, x, top);
            return found(top[0]);
        }
        // The instruction in a delay slot runs before the call takes place. If it sets the register,
        // what it sets is the argument, and it has to be a number whatever came before it.
        Instruction slot = x.getDelaySlotDepth() > 0 ? x.getNext() : null;
        if (slot != null && writes(slot, parameterReg)) {
            return found(follow(f, slot, slot, null).getEndRegisterValue(slot.getAddress(), parameterReg))
                    instanceof Long n ? n : null;
        }
        return found(follow(f, start, x, null).getRegisterValue(x.getAddress(), parameterReg));
    }

    /**
     * What the program asks of the kernel, as two lists.
     * "traps": every instruction that traps into the kernel, as {fn, addr} with, where it is certain,
     *   nr   the number of the system call, or "param": it is the function's own first parameter
     *   arg  its first argument: a number, or "param": the function hands on its own first one
     * "calls": every call of a function that passes its first parameter on as the number, like
     * libc's syscall(), or as the kind of socket call, like uClibc's __socketcall(), and of one
     * that hands it on to such a function: {fn, addr, to} with arg, the first argument of the
     * call, where that is a number or "param".
     */
    private Map<String, Object> systemCalls() throws CancelledException {
        List<Map<String, Object>> traps = new ArrayList<>();
        List<Map<String, Object>> calls = new ArrayList<>();
        Deque<Function> passing = new ArrayDeque<>();
        Set<Function> known = new HashSet<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                if (monitor.isCancelled()) {
                    break;
                }
                lengths.merge(f.getEntryPoint().getOffset(), 1, Integer::sum);
                String trap = trapOf(ins);
                leaving(f, ins, trap != null);
                if (trap == null) {
                    continue;
                }
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("fn", f.getEntryPoint().getOffset());
                m.put("addr", ins.getAddress().getOffset());
                traps.add(m);
                long op = operand(ins);
                if (ins.isInDelaySlot() || !trap.equals(cpu.trap()) || op < cpu.trapMin() || op > cpu.trapMax()) {
                    continue;
                }
                SymbolicPropogator p = follow(f, lineStart(f, ins), ins, null);
                // ARM's old ABI has the number in the instruction, added to 0x900000, and is told
                // from the new one by it: there the instruction is swi 0 and the number is in r7.
                Object nr = !arm || op == 0 ? found(p.getRegisterValue(ins.getAddress(), numberReg))
                        : op >= 0x900000 ? (Object) op : null;
                Object arg = found(p.getRegisterValue(ins.getAddress(), firstReg));
                if (arg == null && firstReg.equals(parameterReg) && untouched(f, ins, firstReg)) {
                    arg = "param";
                }
                if (nr != null) {
                    m.put("nr", nr);
                }
                if (arg != null) {
                    m.put("arg", arg);
                }
                boolean kind = "param".equals(arg) && nr instanceof Long n && n == cpu.socketcall();
                if (("param".equals(nr) || kind) && known.add(f)) {
                    passing.add(f);
                }
            }
        }
        Set<Address> seen = new HashSet<>();
        while (!passing.isEmpty() && !monitor.isCancelled()) {
            Function to = passing.poll();
            for (Reference r : getReferencesTo(to.getEntryPoint())) {
                Function f = getFunctionContaining(r.getFromAddress());
                Instruction x = getInstructionAt(r.getFromAddress());
                if (f == null || x == null || !r.getReferenceType().isFlow() || !seen.add(x.getAddress())) {
                    continue;
                }
                // A thunk hands everything on, and says where it leads in its own entry: see run().
                Object arg = f.isThunk() ? "param" : firstArgument(f, x);
                if (!f.isThunk()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("fn", f.getEntryPoint().getOffset());
                    m.put("addr", x.getAddress().getOffset());
                    m.put("to", to.getEntryPoint().getOffset());
                    if (arg != null) {
                        m.put("arg", arg);
                    }
                    calls.add(m);
                }
                if ("param".equals(arg) && known.add(f)) {
                    passing.add(f);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("traps", traps);
        out.put("calls", calls);
        return out;
    }

    @Override
    public void run() throws Exception {
        File outDir = new File(getScriptArgs()[0]);
        outDir.mkdirs();

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", FORMAT);
        root.put("arch", currentProgram.getLanguageID().getIdAsString());
        root.put("format", currentProgram.getExecutableFormat());
        root.put("big_endian", currentProgram.getLanguage().isBigEndian());
        root.put("image_base", currentProgram.getImageBase().getOffset());

        // Loaded, initialized memory -> one flat file, indexed by block.
        List<Map<String, Object>> blocks = new ArrayList<>();
        long off = 0;
        try (OutputStream mem = new BufferedOutputStream(new FileOutputStream(new File(outDir, "mem.bin")))) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (!b.isInitialized() || !b.isLoaded() || b.getSize() > MAX_BLOCK
                        || off + b.getSize() > MAX_IMAGE) {
                    continue;
                }
                byte[] buf = new byte[(int) b.getSize()];
                b.getBytes(b.getStart(), buf);
                mem.write(buf);
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", b.getName());
                m.put("start", b.getStart().getOffset());
                m.put("size", b.getSize());
                m.put("off", off);
                m.put("w", b.isWrite());
                m.put("x", b.isExecute());
                blocks.add(m);
                off += buf.length;
            }
        }
        root.put("blocks", blocks);

        String[] language = currentProgram.getLanguageID().getIdAsString().split(":");
        Map<String, Object> syscalls = new LinkedHashMap<>();
        cpu = CPUS.get(language[0] + ":" + language[2]);
        if (cpu != null) {
            arm = language[0].equals("ARM");
            numberReg = currentProgram.getRegister(cpu.number());
            firstReg = currentProgram.getRegister(cpu.first());
            parameterReg = cpu.parameter() == null ? null : currentProgram.getRegister(cpu.parameter());
            stackReg = currentProgram.getCompilerSpec().getStackPointer();
            try {
                syscalls = systemCalls();
            } catch (CancelledException e) {
                throw e;
            } catch (Exception e) {
                // The sample is still analysed, and its functions get no names.
                println("PERSEUS_SYSCALLS_FAILED " + e);
            }
        }
        root.put("syscalls", syscalls);

        ReferenceManager rm = currentProgram.getReferenceManager();
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);

        // data address -> entry points of the functions that reference it
        Map<String, Set<Long>> dataRefs = new TreeMap<>();
        List<Map<String, Object>> funcs = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) {
                break;
            }
            if (f.isExternal()) {
                continue;
            }
            long entry = f.getEntryPoint().getOffset();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("addr", entry);
            m.put("name", f.getName());
            m.put("size", f.getBody().getNumAddresses());
            m.put("thunk", f.isThunk());
            if (f.isThunk()) {
                // Where it leads. For a function outside the program that is the address the thunk
                // jumps to, if Ghidra knows it: ARM's kernel helpers are reached like that.
                Function to = f.getThunkedFunction(true);
                Address real = to == null ? null : !to.isExternal() ? to.getEntryPoint()
                        : to.getExternalLocation() == null ? null : to.getExternalLocation().getAddress();
                if (real != null) {
                    m.put("thunk_of", real.getOffset());
                }
            } else if (lengths.containsKey(entry)) {
                m.put("instructions", lengths.get(entry));
                if (jumps.containsKey(entry)) {
                    m.put("jumps", jumps.get(entry));
                }
                if (unresolved.contains(entry)) {
                    m.put("unresolved", true);
                }
            }

            List<Long> callers = new ArrayList<>();
            for (Function c : f.getCallingFunctions(monitor)) {
                callers.add(c.getEntryPoint().getOffset());
            }
            List<Long> callees = new ArrayList<>();
            for (Function c : f.getCalledFunctions(monitor)) {
                callees.add(c.getEntryPoint().getOffset());
            }
            m.put("callers", callers);
            m.put("callees", callees);

            String c = null;
            DecompileResults res = dec.decompileFunction(f, DECOMPILE_TIMEOUT_S, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                c = res.getDecompiledFunction().getC();
            }
            m.put("c", c);
            funcs.add(m);

            for (Address a : rm.getReferenceSourceIterator(f.getBody(), true)) {
                for (Reference r : rm.getReferencesFrom(a)) {
                    if (!r.getReferenceType().isData() || !r.getToAddress().isMemoryAddress()) {
                        continue;
                    }
                    dataRefs.computeIfAbsent(Long.toString(r.getToAddress().getOffset()), k -> new TreeSet<>())
                            .add(entry);
                }
            }
        }
        dec.dispose();
        root.put("functions", funcs);
        root.put("data_refs", dataRefs);

        List<Map<String, Object>> strings = new ArrayList<>();
        for (Data d : currentProgram.getListing().getDefinedData(true)) {
            if (!d.hasStringValue()) {
                continue;
            }
            Object v = d.getValue();
            if (!(v instanceof String)) {
                continue;
            }
            String s = (String) v;
            if (s.length() < 4) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("addr", d.getAddress().getOffset());
            // A long string is cut at the end of a word: half a host name would read as a whole one.
            m.put("value", s.length() > 400 ? s.substring(0, 400).replaceAll("[0-9A-Za-z_.-]+$", "") : s);
            strings.add(m);
        }
        root.put("strings", strings);

        try (Writer w = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "dump.json")), StandardCharsets.UTF_8))) {
            new Gson().toJson(root, w);
        }
        println("PERSEUS_DUMP_OK functions=" + funcs.size() + " strings=" + strings.size());
    }
}
