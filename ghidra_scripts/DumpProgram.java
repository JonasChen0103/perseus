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
import java.util.ArrayList;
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
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;

public class DumpProgram extends GhidraScript {

    private static final int MAX_BLOCK = 64 * 1024 * 1024;
    // Several segments can map the same bytes of a small file, so the blocks are limited in total too.
    private static final long MAX_IMAGE = 512L * 1024 * 1024;
    private static final int DECOMPILE_TIMEOUT_S = 30;

    @Override
    public void run() throws Exception {
        File outDir = new File(getScriptArgs()[0]);
        outDir.mkdirs();

        Map<String, Object> root = new LinkedHashMap<>();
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
