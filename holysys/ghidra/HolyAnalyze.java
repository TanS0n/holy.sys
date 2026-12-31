// Reads a driver statically and writes the result as JSON.
//@category Holy.sys
import com.google.gson.GsonBuilder;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

public class HolyAnalyze extends GhidraScript {
    static final Set<String> RISKY = Set.of("MmMapIoSpace", "MmMapIoSpaceEx", "ZwMapViewOfSection", "MmCopyMemory",
        "MmCopyVirtualMemory", "ZwTerminateProcess", "ZwOpenProcess", "HalSetBusDataByOffset", "MmGetPhysicalAddress",
        "memcpy", "memmove", "RtlCopyMemory", "MmMapLockedPagesSpecifyCache", "KeStackAttachProcess", "ZwWriteFile");
    static final Pattern DISPATCH = Pattern.compile("(?:MajorFunction\\[(?:0xe|14)\\]|\\+ 0xe0\\)|\\[0x1c\\])\\s*=\\s*(?:\\([^)]*\\)\\s*)?&?(\\w+);");
    static final Pattern CODE = Pattern.compile("(==|!=|case|<|>|\\+|-)\\s*(-?)(0x[0-9a-f]{5,8})\\b");
    static final Pattern CHECK = Pattern.compile("\\+ 0x(?:868|870)\\)|\\+ 0xb8\\) \\+ (?:0x10|8)\\)|ProbeForRead|ProbeForWrite|SeSinglePrivilegeCheck|SeAccessCheck|InputBufferLength|OutputBufferLength|0xc0000023|0xc000000d|0xc0000004");
    static final Pattern WDFQUEUE = Pattern.compile("\\(\\*\\*?(?:\\([^()]*\\*+\\))?\\s*\\(?[^;]{0,60}\\+ 0x4c0\\)\\)");
    static final Pattern CALLBACK = Pattern.compile("=\\s*(?:\\([^)]*\\)\\s*)?&?(FUN_\\w+)\\s*;");
    static final Pattern SMALL = Pattern.compile("(?:==|!=|<|>|case)\\s*(0x[0-9a-f]{1,4}|[0-9]{1,5})\\b|\\b(0x[0-9a-f]{1,4}|[0-9]{1,5})\\s*(?:<|>|==|!=)");
    DecompInterface dec;
    Map<Function, String> cache = new HashMap<>();

    String code(Function f) throws Exception {
        if (!cache.containsKey(f)) {
            DecompileResults r = dec.decompileFunction(f, 30, monitor);
            cache.put(f, r.getDecompiledFunction() == null ? "" : r.getDecompiledFunction().getC());
        }
        return cache.get(f);
    }

    String name(Function f) { return f.isThunk() ? f.getThunkedFunction(true).getName() : f.getName(); }

    /** Splits the arguments of a call, starting at the opening parenthesis. */
    static List<String> args(String c, int open) {
        List<String> out = new ArrayList<>();
        int depth = 0, from = open + 1;
        for (int i = open; i < c.length(); i++) {
            char x = c.charAt(i);
            if (x == '(') depth++;
            if ((x == ',' && depth == 1) || (x == ')' && depth == 1)) { out.add(c.substring(from, i).trim()); from = i + 1; }
            if (x == ')' && --depth == 0) break;
        }
        return out;
    }

    static boolean uses(String text, Set<String> names) {
        for (String n : names) if (Pattern.compile("\\b" + n + "\\b").matcher(text).find()) return true;
        return false;
    }

    static final Pattern ASSIGN = Pattern.compile("(\\w+) = ([^;=]{1,120});");
    static final Pattern CALL = Pattern.compile("\\b(FUN_\\w+)\\(");

    /** Follows the input buffer and its length through the calls and reports accesses without a length check. */
    void unchecked(Function f, Set<String> buf, Set<String> len, int d, Set<String> seen, List<Map<String, Object>> out) throws Exception {
        if (d > 4 || !seen.add(f.getName() + buf + len)) return;
        String c = code(f), full = c;
        buf = new HashSet<>(buf); len = new HashSet<>(len);
        if (d == 0) {   // input buffer, length and user pointer get fixed names, even when Ghidra merges them
            String stack = "\\*\\([^()]*\\*\\)\\(param_2 \\+ 0xb8\\)";
            Matcher v = Pattern.compile("(\\w+) = (?:\\([^()]*\\))?" + stack + ";").matcher(c);
            while (v.find()) stack += "|\\b" + v.group(1) + "\\b";
            c = c.replaceAll("\\*\\([^()]*\\*\\)\\((?:" + stack + ") \\+ 0x10\\)", "INLEN")
                 .replaceAll("\\*\\([^()]*\\*\\)\\((?:" + stack + ") \\+ 8\\)", "OUTLEN")
                 .replaceAll("\\*\\([^()]*\\*\\)\\((?:" + stack + ") \\+ 0x20\\)", "USERPTR")
                 .replaceAll("\\*\\([^()]*\\*\\)\\(param_2 \\+ 0x18\\)", "SYSBUF");
            buf.add("SYSBUF"); len.add("INLEN"); len.add("OUTLEN");   // the buffer is as large as the larger of the two
            Set<String> user = new HashSet<>(Set.of("USERPTR"));
            Matcher m = ASSIGN.matcher(c);
            while (m.find()) if (m.group(2).matches("(?:\\([^()]*\\))?USERPTR")) user.add(m.group(1));
            boolean neither = false;
            for (String x : full.split("[^0-9a-fx]")) if (x.matches("0x[0-9a-f]{5,8}")) neither |= (Long.decode(x) & 3) == 3 && Long.decode(x) < 0xc0000000L;
            for (String u : user) if (neither && !c.contains("ProbeFor") && !c.contains("MmHighestUserAddress") && !c.contains("MmUserProbeAddress")
                && Pattern.compile("(?<![\\w)] )\\*" + u + "\\b|\\*\\([^()]*\\*\\)\\(?" + u + "\\b|\\b" + u + "\\[").matcher(c).find()) {
                Map<String, Object> o = new LinkedHashMap<>();
                o.put("offset", offset(f)); o.put("size", f.getBody().getNumAddresses()); o.put("position", 0); o.put("length_passed", false); o.put("neither", true);
                o.put("code", full.length() > 6000 ? full.substring(0, 6000) + "\n..." : full);
                out.add(o); break;
            }
        }
        for (int round = 0; round < 2; round++) {
            Matcher m = ASSIGN.matcher(c);
            while (m.find()) {
                String r = m.group(2);
                if (d == 0 && r.matches("\\*\\([^)]*\\*\\)\\(param_2 \\+ 0x18\\)")) buf.add(m.group(1));
                else if (d == 0 && r.matches("(?:\\([^()]*\\))?(?:INLEN|OUTLEN)|\\*\\(\\w+ \\*\\)\\(.*\\+ 0x10\\)")) len.add(m.group(1));
                else if (r.matches("(?:\\([^)]*\\))?\\w+") && uses(r, buf)) buf.add(m.group(1));
            }
        }
        if (buf.isEmpty()) return;
        expected(c, buf);
        // Which length is checked? A comparison with a number only covers up to that number
        boolean checked = false; long upto = -1;
        for (String l : len) {
            Matcher k = Pattern.compile("(\\w+)\\)?\\s*(?:<=?|>=?|==|!=)\\s*(?:\\([^()]*\\))?" + l + "\\b|\\b" + l + "\\s*(?:<=?|>=?|==|!=)\\s*(?:\\([^()]*\\))?(\\w+)").matcher(c);
            while (k.find()) {
                String n = k.group(1) != null ? k.group(1) : k.group(2);
                if (n.matches("0x[0-9a-f]+|\\d+")) { if (n.length() < 15) upto = Math.max(upto, Long.decode(n)); } else checked = true;
            }
        }
        long far = -1;
        for (String b : buf) {
            Matcher m = Pattern.compile("\\*\\([^()]*\\*\\)\\((?:\\(longlong\\))?" + b + " \\+ (0x[0-9a-f]+|\\d+)\\)|\\b" + b + "\\[(0x[0-9a-f]+|\\d+)\\]|\\*" + b + "\\b").matcher(c);
            while (m.find()) far = Math.max(far, m.group(1) != null ? Long.decode(m.group(1)) : m.group(2) != null ? Long.decode(m.group(2)) : 0);
        }
        // position 0 is safe if the buffer is checked for presence
        if (far == 0) for (String b : buf) if (Pattern.compile("\\b" + b + "\\s*[!=]=\\s*(?:\\([^()]*\\))?0x0\\b").matcher(c).find()) far = -1;
        if (far >= 0 && !checked && far > upto) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("offset", offset(f)); o.put("size", f.getBody().getNumAddresses()); o.put("position", far); o.put("length_passed", !len.isEmpty()); o.put("checked_to", upto);
            o.put("code", full.length() > 6000 ? full.substring(0, 6000) + "\n..." : full);
            out.add(o);
        }
        Matcher m = CALL.matcher(c);
        while (m.find()) {
            List<String> a = args(c, m.end() - 1);
            Set<String> b2 = new HashSet<>(), l2 = new HashSet<>();
            for (int i = 0; i < a.size(); i++) {
                if (a.get(i).matches("(?:\\([^)]*\\))*\\w+")) {
                    if (uses(a.get(i), buf)) b2.add("param_" + (i + 1));
                    else if (uses(a.get(i), len)) l2.add("param_" + (i + 1));
                }
            }
            if (!b2.isEmpty() && !(f.getName().equals(m.group(1)))) for (Function g : getGlobalFunctions(m.group(1))) unchecked(g, b2, l2, d + 1, seen, out);
        }
    }

    /** Safe spot for a probe: at least 5 bytes without a jump, a call or an access to foreign memory. */
    List<Object> spot(ghidra.program.model.address.AddressSetView block) {
        var base = currentProgram.getImageBase();
        List<Object> run = new ArrayList<>();
        long start = 0, length = 0;
        for (var in : currentProgram.getListing().getInstructions(block, true)) {
            long at = in.getAddress().subtract(base), target = -1;
            boolean ok = in.getFlowType().isFallthrough() && in.getFlows().length == 0
                && !currentProgram.getRelocationTable().getRelocations(new ghidra.program.model.address.AddressSet(in.getMinAddress(), in.getMaxAddress())).hasNext();
            for (int i = 0; ok && i < in.getNumOperands(); i++) {
                String t = in.getDefaultOperandRepresentation(i);
                Matcher m = Pattern.compile("\\[(0x[0-9a-f]+)\\]").matcher(t);
                if (m.find()) target = Long.decode(m.group(1)) - base.getOffset();
                else if (t.contains("[") && !t.contains("[RSP") && !in.getMnemonicString().equals("LEA")) ok = false;
            }
            if (!ok || (!run.isEmpty() && at != start + length)) { run.clear(); length = 0; if (!ok) continue; }
            if (run.isEmpty()) start = at;
            run.add(List.of(in.getLength(), target)); length += in.getLength();
            if (length >= 5) return List.of(start, run);
        }
        return null;
    }

    static final Map<String, Integer> WIDTH = Map.ofEntries(Map.entry("char", 1), Map.entry("byte", 1), Map.entry("uchar", 1), Map.entry("undefined1", 1),
        Map.entry("short", 2), Map.entry("ushort", 2), Map.entry("undefined2", 2), Map.entry("int", 4), Map.entry("uint", 4), Map.entry("undefined4", 4),
        Map.entry("longlong", 8), Map.entry("ulonglong", 8), Map.entry("undefined8", 8));
    Set<List<Long>> fields = new LinkedHashSet<>();

    /** Remembers which value the driver expects at which position of the input: position, width, value. */
    void expected(String c, Set<String> buf) {
        String num = "(-?0x[0-9a-f]+|-?\\d+|'.')", cmp = "\\s*(?:==|!=|<=?|>=?)\\s*";
        for (String b : buf) {
            Matcher t = Pattern.compile("\\b(\\w+) \\*" + b + "\\b").matcher(c);
            int own = t.find() ? WIDTH.getOrDefault(t.group(1), 0) : 0;
            // *(int *)(buffer + 8)  |  buffer[2]  |  *buffer, then the variables that receive such a value
            String access = "\\*\\((\\w+) \\*\\)\\(?(?:\\(longlong\\))?" + b + "\\b(?: \\+ (0x[0-9a-f]+|\\d+))?\\)?|\\b" + b + "\\[(0x[0-9a-f]+|\\d+)\\]|(?<![\\w)] )(?<!\\))\\*" + b + "\\b";
            Matcher m = Pattern.compile("(?:(\\w+) = )?(?:\\((?<cast>\\w+)\\))?(?:" + access + ")(?:" + cmp + num + ")?").matcher(c);
            while (m.find()) {
                int w = m.group(3) != null ? WIDTH.getOrDefault(m.group(3), 0) : own;
                if (w == 0) continue;
                int full = w;
                if (m.group("cast") != null) w = Math.min(w, WIDTH.getOrDefault(m.group("cast"), w));   // (short)field reads only 2 bytes
                long at = m.group(4) != null ? Long.decode(m.group(4)) : m.group(5) != null ? Long.decode(m.group(5)) * full : 0;
                if (m.group(6) != null) field(at, w, m.group(6));
                if (m.group(1) == null) continue;
                Matcher k = Pattern.compile("\\b" + m.group(1) + "\\b" + cmp + num).matcher(c);
                while (k.find()) field(at, w, k.group(1));
                Matcher sw = Pattern.compile("switch\\(" + m.group(1) + "\\)([^}]*)").matcher(c);
                if (sw.find()) { Matcher k2 = Pattern.compile("case " + num).matcher(sw.group(1)); while (k2.find()) field(at, w, k2.group(1)); }
            }
        }
    }

    void field(long at, long width, String v) {
        try { if (at < 4096 && fields.size() < 200) fields.add(List.of(at, width, v.startsWith("'") ? (long) v.charAt(1) : Long.decode(v))); }
        catch (NumberFormatException e) { /* larger than signed 64 bit: skip */ }
    }

    String offset(Function f) {
        return "0x" + Long.toHexString(f.getEntryPoint().subtract(currentProgram.getImageBase()));
    }

    public void run() throws Exception {
        long end = System.currentTimeMillis() + 1000L * Long.parseLong(getScriptArgs()[1]);
        dec = new DecompInterface();
        dec.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        boolean complete = true;
        Map<Function, Integer> depth = new LinkedHashMap<>();
        Map<Function, Function> parent = new HashMap<>();
        Deque<Function> queue = new ArrayDeque<>();
        // first search from the entry point for the assignment of the IOCTL routine
        Set<Function> init = new LinkedHashSet<>();
        for (var a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
            Function f = fm.getFunctionAt(a);
            if (f != null && init.add(f)) queue.add(f);
        }
        Set<Function> dispatch = new LinkedHashSet<>();
        while (!queue.isEmpty() && init.size() < 400) {
            if (System.currentTimeMillis() > end) { complete = false; break; }
            Function f = queue.poll();
            Matcher m = DISPATCH.matcher(code(f));
            while (m.find()) for (Function g : getGlobalFunctions(m.group(1))) dispatch.add(g);
            for (Function g : f.getCalledFunctions(monitor))
                if (!g.isExternal() && !g.isThunk() && init.add(g)) queue.add(g);
        }
        // WDF drivers register their routines through WdfIoQueueCreate (table entry 152, i.e. offset 0x4c0)
        boolean wdf = !getGlobalFunctions("WdfVersionBind").isEmpty()
            || currentProgram.getSymbolTable().getExternalSymbols("WdfVersionBind").hasNext()
            || currentProgram.getSymbolTable().getSymbols("WdfVersionBind").hasNext();
        int queues = 0;
        if (wdf) for (Function f : fm.getFunctions(true)) {
            if (System.currentTimeMillis() > end) { complete = false; break; }
            if (f.isThunk() || f.isExternal()) continue;
            String c = code(f);
            if (!WDFQUEUE.matcher(c).find()) continue;
            queues++;
            Matcher m = CALLBACK.matcher(c);
            while (m.find()) for (Function g : getGlobalFunctions(m.group(1)))
                if (g.getParameterCount() >= 4 && CODE.matcher(code(g)).find()) dispatch.add(g);
        }
        queue.clear();
        for (Function f : dispatch) { depth.put(f, 0); queue.add(f); }
        List<Map<String, Object>> patterns = new ArrayList<>();
        for (Function f : dispatch) unchecked(f, new HashSet<>(), new HashSet<>(), 0, new HashSet<>(), patterns);
        Set<String> codes = new TreeSet<>();
        Map<Long, Integer> small = new HashMap<>();
        List<Map<String, Object>> findings = new ArrayList<>();
        while (!queue.isEmpty()) {
            if (System.currentTimeMillis() > end) { complete = false; break; }
            Function f = queue.poll();
            int d = depth.get(f);
            String c = code(f);
            if (d <= 3) {
                Matcher n = SMALL.matcher(c);
                // Ghidra shows single bytes as characters or negative numbers, so read the compare instructions as well
                if (d <= 1) for (var in : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                    if (!in.getMnemonicString().equals("CMP")) continue;
                    var k = in.getScalar(1);
                    if (k != null && k.bitLength() <= 32) { long v = in.toString().contains("byte ptr") ? k.getUnsignedValue() & 0xff : k.getUnsignedValue(); if (v > 1 && v <= 4096) small.merge(v, 2, Integer::sum); }
                }
                while (n.find()) small.merge(Long.decode(n.group(1) != null ? n.group(1) : n.group(2)), d == 0 ? 8 : 4 - d, Integer::sum);
            }
            if (d <= 2) {
                Matcher m = CODE.matcher(c);
                while (m.find()) {
                    long v = Long.parseLong(m.group(3).substring(2), 16);
                    // Ghidra shows codes from 0x80000000 on as negative numbers
                    if (!m.group(2).isEmpty() && !m.group(1).equals("+")) v = -v & 0xffffffffL;
                    long type = v >> 16;
                    if (type > 0 && (type < 0xc000 || type > 0xc0ff) && type < 0xfff0 && type != 0x3fff && type != 0x7fff) codes.add("0x" + Long.toHexString(v));
                }
            }
            Set<String> risky = new TreeSet<>();
            for (Function g : f.getCalledFunctions(monitor)) {
                if (RISKY.contains(name(g))) risky.add(name(g));
                if (!g.isExternal() && !g.isThunk() && d < 6 && !depth.containsKey(g)) {
                    depth.put(g, d + 1); parent.put(g, f); queue.add(g);
                }
            }
            if (c.contains("wrmsr") || c.contains("WRMSR")) risky.add("WRMSR");
            if (risky.isEmpty()) continue;
            List<String> path = new ArrayList<>();
            boolean check = false;
            for (Function g = f; g != null; g = parent.get(g)) {
                path.add(0, offset(g));
                check |= CHECK.matcher(code(g)).find();
            }
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("offset", offset(f)); o.put("risky", risky); o.put("path", path);
            o.put("check_seen", check); o.put("code", c.length() > 12000 ? c.substring(0, 12000) + "\n..." : c);
            findings.add(o);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("functions", fm.getFunctionCount());
        out.put("dispatch", dispatch.stream().map(this::offset).toList());
        out.put("numbers", small.entrySet().stream().filter(e -> e.getKey() > 0 && e.getKey() <= 4096)
            .sorted((a, b) -> b.getValue() - a.getValue()).limit(40).map(Map.Entry::getKey).sorted().toList());
        out.put("wdf", wdf); out.put("wdf_queues", queues);
        out.put("ioctls", codes); out.put("reached", depth.size());
        List<Long> blocks = new ArrayList<>();
        Map<Long, Object> spots = new TreeMap<>();
        var model = new ghidra.program.model.block.BasicBlockModel(currentProgram);
        for (Function f : depth.keySet()) {
            var it = model.getCodeBlocksContaining(f.getBody(), monitor);
            while (it.hasNext() && blocks.size() < 3000) {
                var b = it.next();
                long at = b.getFirstStartAddress().subtract(currentProgram.getImageBase());
                blocks.add(at);
                List<Object> s = spot(b);
                if (s != null) spots.put(at, s);
            }
        }
        out.put("blocks", blocks.stream().distinct().sorted().toList());
        out.put("fields", fields);
        out.put("spots", spots);
        out.put("patterns", patterns);
        out.put("complete", complete); out.put("findings", findings);
        Files.writeString(Path.of(getScriptArgs()[0]), new GsonBuilder().setPrettyPrinting().create().toJson(out));
        println("HOLY fertig");
    }
}
