"""Controls the test VM (QEMU). Every run uses a throwaway copy, the VM has no network."""
import concurrent.futures, ctypes, json, os, queue, re, secrets, shutil, struct, subprocess, tempfile, threading, time
import pefile
import paths
import deep

BUGCHECKS = {0x0A: "Ungültiger Speicherzugriff", 0x1E: "Unbehandelte Ausnahme", 0x3B: "Ausnahme im Systemaufruf",
             0x50: "Zugriff auf nicht vorhandenen Speicher", 0x7E: "Unbehandelte Ausnahme", 0xD1: "Ungültiger Speicherzugriff im Treiber",
             0xF7: "Stapelüberlauf erkannt", 0x139: "Beschädigte Kernel-Struktur erkannt", 0x19: "Beschädigter Speicherblock",
             0xC1: "Über das Ende eines Speicherblocks geschrieben", 0xCD: "Über das Ende eines Speicherblocks gegriffen", 0xC2: "Fehlerhafte Speicherfreigabe", 0xC4: "Driver Verifier meldet einen Verstoß"}


def qemu(name):
    for p in (shutil.which(name), *(os.path.join(d, *sub, name + ".exe") for d in deep.places() for sub in (("qemu",), ()))):
        if p and os.path.isfile(p):
            return p
    raise RuntimeError("QEMU wurde nicht gefunden.")


def image():
    places = [os.path.join(os.path.dirname(d), "vm", "base.qcow2") for d in deep.tool_dirs()]
    return next((p for p in places if os.path.isfile(p)), places[0])


def ready():
    return os.path.isfile(image())


def agent():
    return paths.base("vm", "agent.exe")


def parse(text):
    r = {"hello": "HELLO" in text, "done": bool(re.search(r"^DONE", text, re.M)), "last": None, "base": None,
         "stack": re.findall(r"^STACK (\+0x[0-9a-f]+)", text, re.M),
         "devices": re.findall(r"^DEVICE (\w+) (.+?)\r?$", text, re.M), "error": None, "noload": None, "bugcheck": None, "accepted": None, "prepared": "PREPARED" in text, "pnp": "PNPSTART" in text, "pnpfail": "PNPFAIL" in text,
         "combos": list(dict.fromkeys(re.findall(r"^OK (\d+,\d+,\d+)\r?$", text, re.M))),
         "leaks": [dict(zip(("i", "code", "offset", "kind", "value"), (int(a), hex(int(b)), int(c), d, v))) for a, b, c, d, v in
                   re.findall(r"^LEAK (\d+) (\d+) (\d+) (modul|speicher) (0x[0-9a-f]+)\r?$", text, re.M)],
         "hang": bool(re.search(r"^HANG", text, re.M)), "loading": "LOADING" in text, "pnpstep": bool(re.search(r"^PNP\r?$", text, re.M)), "nodevice": "NODEVICE" in text}
    r["marks"] = int(m[1]) if (m := re.search(r"^MARKS (\d+)\r?$", text, re.M)) else 0
    r["nocov"] = m[1] if (m := re.search(r"^NOCOV (.+?)\r?$", text, re.M)) else None
    r["news"] = [int(x) for x in re.findall(r"^NEW (\d+)\r?$", text, re.M)]
    r["cov"] = [(int(a), [int(x) for x in b.split(",")]) for a, b in re.findall(r"^COV (\d+) ([\d,]+)\r?$", text, re.M)]
    if m := re.findall(r"^R (\d+)\r?$", text, re.M):
        r["last"] = int(m[-1])
    for key, pat in (("error", r"^ERROR (.+?)\r?$"), ("noload", r"^NOLOAD (\d+)"), ("base", r"^BASE (0x[0-9a-f]+)"),
                     ("accepted", r"^ACCEPTED (\d+)"), ("bugcheck", r"^BUGCHECK (.+?)\r?$")):
        if m := re.search(pat, text, re.M):
            r[key] = m[1]
    return r


def first_number(lines):
    return next((int(x[6:]) for x in lines if x.startswith("start=")), 0)


def numbers_file(serial):
    return serial + ".nr"


def last_number(serial, start=0):
    """Last request from the fast log. It holds one byte per request, the first one is only the self-test.

    The length gives the number, the byte itself is the cross-check."""
    try:
        with open(numbers_file(serial), "rb") as f:
            n = f.seek(0, 2)
            if n < 2:
                return None
            f.seek(n - 1)
            i = start + n - 2
            return i if f.read(1)[0] == i & 0xff else None
    except OSError:
        return None


def command(disk, job, serial, accel):
    cpu = ["-accel", "whpx", "-cpu", "host"] if accel == "whpx" else ["-accel", "tcg,thread=multi,tb-size=1024", "-cpu", "qemu64,-svm,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16"]
    esc = lambda p: p.replace(",", ",,")
    return [qemu("qemu-system-x86_64"), "-name", "HolySys", "-machine", "q35", *cpu, "-smp", "4", "-m", "3072",
            "-smbios", "type=1,manufacturer=HolySys,product=HolySysTestVM", "-nic", "none", "-display", "none",
            "-no-reboot", "-drive", f"file={esc(disk)},if=ide,format=qcow2", "-drive", f"file=fat:ro:{esc(job)},if=none,id=job,format=raw,readonly=on",
            "-device", "qemu-xhci,id=usb", "-device", "usb-storage,drive=job,removable=on,bus=usb.0",
            "-chardev", f"file,id=nummern,path={esc(numbers_file(serial))}", "-device", "isa-debugcon,iobase=0x5c0,chardev=nummern",
            "-serial", f"file:{esc(serial)}", "-qmp", "stdio"]


_job = None


def guard(p):
    """Ties a VM to Holy.sys: when the program ends, however that happens, Windows ends the VM too."""
    global _job
    k = ctypes.WinDLL("kernel32")
    k.CreateJobObjectW.restype = ctypes.c_void_p
    if not _job:
        _job = k.CreateJobObjectW(None, None)
        info = ctypes.create_string_buffer(144)  # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        info[16:20] = struct.pack("<I", 0x2000)  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k.SetInformationJobObject(ctypes.c_void_p(_job), 9, info, 144)
    k.AssignProcessToJobObject(ctypes.c_void_p(_job), ctypes.c_void_p(int(p._handle)))
    return p


def plain_path():
    return os.path.join(os.path.dirname(image()), "ohne-verifier.qcow2")


def plain_image():
    """Base image without Driver Verifier, for the control test under normal conditions."""
    p = plain_path()
    return p if os.path.isfile(p) else None


def overlay(folder, base=None):
    path = os.path.join(folder, secrets.token_hex(4) + ".qcow2")
    subprocess.run([qemu("qemu-img"), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base or image(), path],
                   check=True, capture_output=True, creationflags=paths.NOWIN)
    return path


def fill(folder, driver, lines):
    os.makedirs(folder)
    shutil.copyfile(agent(), os.path.join(folder, "agent.exe"))
    if driver:
        shutil.copyfile(driver, os.path.join(folder, "driver.sys"))
    if "marks=1" in lines:
        shutil.copyfile(paths.base("vm", "holycov.sys"), os.path.join(folder, "holycov.sys"))
    with open(os.path.join(folder, "job.txt"), "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


class Machine:
    """A running test VM. With wait=True it boots and waits for a job that is plugged in later."""

    def __init__(self, folder, disk, driver=None, lines=(), accel="whpx", wait=False, extra=()):
        self.disk, self.dir = disk, os.path.join(folder, "m" + secrets.token_hex(4))
        os.mkdir(self.dir)
        self.serial, self.born = os.path.join(self.dir, "com1.log"), time.time()
        first = os.path.join(self.dir, "job")
        fill(first, driver, ["mode=wait"] if wait else list(lines))
        self.start = first_number(lines)
        self.err = open(os.path.join(self.dir, "err.txt"), "w+", encoding="utf-8", errors="replace")
        cmd = command(disk, first, self.serial, accel) + list(extra)
        for _ in range(20):
            self.p = guard(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, text=True,
                                            encoding="utf-8", errors="replace", creationflags=paths.NOWIN))
            self.replies = queue.Queue()
            threading.Thread(target=self._read, args=(self.p, self.replies), daemon=True).start()
            if "return" in self.ask("qmp_capabilities") or not self._short_of_memory():
                break
            time.sleep(10)  # not enough memory right now: wait until other VMs are done

    def _short_of_memory(self):
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            return False
        self.err.seek(0)
        text = self.err.read()
        self.err.seek(0)
        self.err.truncate()
        self.err.write("" if "guest memory" in text else text)
        self.err.flush()
        return "guest memory" in text

    @staticmethod
    def _read(p, replies):
        for line in p.stdout:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if "return" in m or "error" in m:
                replies.put(m)
        replies.put({"error": {"desc": "VM beendet"}})

    def ask(self, name, wait=20, **args):
        try:
            self.p.stdin.write(json.dumps({"execute": name, "arguments": args}) + "\n")
            self.p.stdin.flush()
            m = self.replies.get(timeout=wait)
        except (OSError, queue.Empty) as e:
            return {"error": {"desc": repr(e)}}
        return m

    def text(self):
        try:
            with open(self.serial, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def give(self, driver, lines):
        """Plugs a second USB stick with the job into the waiting VM."""
        job = os.path.join(self.dir, "job2")
        fill(job, driver, lines)
        self.start = first_number(lines)
        path = job.replace("\\", "/").replace(",", ",,")
        r = self.ask("human-monitor-command", **{"command-line": f'drive_add 0 "file=fat:ro:{path},if=none,id=job2,format=raw,readonly=on"'})
        if "OK" not in str(r.get("return")):
            return False
        return "return" in self.ask("device_add", driver="usb-storage", drive="job2", removable=True, bus="usb.0", id="stick2")

    def finish(self, limit, stop=lambda: False):
        end, timed_out = time.time() + limit, False
        try:
            while self.p.poll() is None:
                if stop() or time.time() > end:
                    timed_out = True
                    self.p.kill()
                if re.search(r"^DONE\r?$", self.text()[-200:], re.M):
                    break  # the result is final, nobody has to wait for the shutdown
                time.sleep(0.25)
        finally:
            self.kill()
        r = parse(self.text())
        if (n := last_number(self.serial, self.start)) is not None:
            r["last"] = n
        r["timeout"] = timed_out
        if not r["hello"] and self.p.returncode and not timed_out and not r["done"]:
            self.err.seek(0)
            raise RuntimeError("Die Test-VM startet nicht: " + self.err.read()[-500:])
        return r

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()


def boot(disk, driver, job_lines, limit, accel="whpx", stop=lambda: False):
    """Runs the VM until it exits. A reboot after a blue screen ends QEMU because of -no-reboot."""
    with tempfile.TemporaryDirectory(prefix="holyjob", ignore_cleanup_errors=True) as t:
        m = Machine(t, disk, driver, job_lines, accel)
        try:
            return m.finish(limit, stop)
        finally:
            m.kill()
            m.err.close()


def free_gb():
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in "abcdefg"]
    s = Status(length=ctypes.sizeof(Status))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return min(s.b, s.d) / 2 ** 30  # physical memory and memory that can be committed (including the page file)


class Pool:
    """Keeps freshly booted throwaway VMs ready. Each one is used for a single job."""

    def __init__(self, folder, spare=2):
        self.folder, self.spare, self.warm = folder, spare, []
        self.lock, self.closed, self.used = threading.Lock(), False, 0
        self.refill()

    def refill(self):
        with self.lock:
            while not self.closed and len(self.warm) < self.spare and free_gb() > 6:
                self.warm.append(Machine(self.folder, overlay(self.folder), wait=True))

    def run(self, driver, lines, limit, stop=lambda: False, base=None):
        """Runs a job and returns the result and the disk."""
        m = None
        with self.lock:
            self.warm = [w for w in self.warm if w.p.poll() is None]
            if self.warm and not base:
                m = self.warm.pop(0)
        if m:
            end = time.time() + 120
            while "WAITING" not in m.text() and m.p.poll() is None and time.time() < end and not stop():
                time.sleep(0.25)
            if "WAITING" in m.text() and m.give(driver, lines):
                self.used += 1
            else:
                m.kill()
                m = None
        if not m:
            end = time.time() + 300
            while free_gb() < 4.5 and time.time() < end and not stop():
                time.sleep(1)  # start only when enough memory is free
            m = Machine(self.folder, overlay(self.folder, base), driver, lines)
        if not base:
            threading.Thread(target=self.refill, daemon=True).start()
        r = m.finish(limit, stop)
        if r["last"] is None and (r["error"] or "").startswith("start") and not stop():
            # the job did not arrive in the standby VM: retry once with a fresh VM
            m = Machine(self.folder, overlay(self.folder, base), driver, lines)
            r = m.finish(limit, stop)
        return r, m.disk

    def close(self):
        with self.lock:
            self.closed = True
            for m in self.warm:
                m.kill()
                m.err.close()
            self.warm = []


def crashed(r):
    return r["last"] is not None and not r["done"] and not r["hang"] and not r["timeout"] and not r["error"]


def show(folder, lines, i):
    job = os.path.join(folder, "show.txt")
    with open(job, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")
    out = subprocess.run([agent(), "--show", job, str(i)], check=True, capture_output=True, text=True,
                         creationflags=paths.NOWIN).stdout.split()
    return {"code": out[0], "in_size": int(out[1]), "out_size": int(out[2]), "data": out[3].strip("-"), "ptr": int(out[4]), "reopen": out[5] == "1"}


def prepare(disk):
    """Enables Driver Verifier and the monitoring of the input buffer once in the base image."""
    if not boot(disk, agent(), ["mode=prepare"], 300)["prepared"]:
        raise RuntimeError("Die Test-VM ließ sich nicht vorbereiten.")


def raw(q):
    return f"ptr={q.get('ptr', 0)}\nraw={int(q['code'], 16)},{q['in_size']},{q['out_size']},{q['data']}"


def many(jobs, pool, driver, stop):
    """Runs several jobs in separate, fresh VM copies, at most three at a time.
    A job is (lines, base image). Answer per job: True crash, False no crash, None invalid."""
    def one(job):
        if stop():
            return None
        r, _ = pool.run(driver, job[0], 600, stop, job[1])
        return crashed(r) if r["last"] is not None and not r["timeout"] else None
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        return list(ex.map(one, jobs))


def shrink(q, run, say):
    """Sets input bytes to 0 as long as the crash remains. What is left is what matters."""
    data, block = bytearray.fromhex(q["data"]), max(4, -(-q["in_size"] // 3))
    for _ in range(4):
        parts = [p for p in range(0, len(data), block) if any(data[p:p + block])][:6]
        if not parts:
            break
        say(f"Auslöser wird verkleinert, Blockgröße {block}")
        tries = []
        for p in parts:
            d = bytearray(data)
            d[p:p + block] = bytes(len(d[p:p + block]))
            tries.append(d)
        res = run([[raw(q | {"data": d.hex()}), "start=0", "count=1"] for d in tries])
        for p, ok in zip(parts, res):
            if ok:
                data[p:p + block] = bytes(len(data[p:p + block]))
        if block == 4:
            break
        block = max(4, block // 3 // 4 * 4)
    small = q | {"data": data.hex()}
    return small if small == q or run([[raw(small), "start=0", "count=1"]])[0] else q


def reduce(common, first, last, run, say):
    """Reduces a sequence to the steps the crash depends on."""
    job = lambda ids: common + ["idx=" + ",".join(map(str, ids))]
    size = [n for n in (2, 8, 32, 128, 512) if n < last - first + 1]
    say("Verkettung gefunden, sie wird auf die entscheidenden Schritte gekürzt")
    ok = run([job(range(last - n + 1, last + 1)) for n in size])
    ids = next((list(range(last - n + 1, last + 1)) for n, x in zip(size, ok) if x), list(range(first, last + 1)))
    parts = 3
    for _ in range(16):
        if len(ids) <= 2:
            break
        step = -(-len(ids) // parts)
        tries = [ids[:k] + ids[k + step:] for k in range(0, len(ids), step)]
        tries = [x for x in tries if x]
        won = None
        for k in range(0, len(tries), 3):  # at most three VMs at a time
            got = run([job(x) for x in tries[k:k + 3]])
            won = next((x for x, crash in zip(tries[k:k + 3], got) if crash), None)
            if won:
                break
        if won:
            ids, parts = won, max(2, parts - 1)
        elif step == 1:
            break
        else:
            parts = min(len(ids), parts * 2)
    return ids


def investigate(r, disk, driver, common, i, repeats, t, pool, say, stop, race=False):
    """Reads the crash and looks for the simplest way to repeat it."""
    with pefile.PE(driver, fast_load=True) as pe:
        size = pe.OPTIONAL_HEADER.SizeOfImage
    say("Absturz gefunden, Absturzdaten werden gelesen")
    q = show(t, common, i)
    run = lambda jobs: many([(x, None) for x in jobs], pool, driver, stop)
    back = max(0, i - 2000)
    quick = [] if race else ["marks=1"]
    ways = [("einzeln", [raw(q), "start=0", "count=1"], "eine einzelne Anfrage"),
            ("wiederholt", [raw(q), "start=0", "count=20000"], "dieselbe Anfrage, bis zu 20.000-mal hintereinander"),
            ("gemischt", ["seed=31", f"codes={q['code']}", next(x for x in common if x.startswith("sizes=")), "grid=1", "start=0", "count=7200"],
             "denselben Anfragecode mit wechselnden Größen"),
            ("folge", common + quick + [f"start={back}", f"count={i - back + 1}"], f"eine Folge von {i - back + 1} Anfragen")]
    if back:
        ways.append(("ganz", common + quick + ["start=0", f"count={i + 1}"], f"den ganzen Ablauf mit {i + 1} Anfragen"))
    if race:  # sent concurrently: single requests say little here
        ways = [("gleichzeitig", common + [f"start={back}", f"count={i - back + 2000}"], "gleichzeitig gesendete Anfragen")] * 2
    # read the crash data and try the replay paths at the same time
    with concurrent.futures.ThreadPoolExecutor(1) as ex:
        reading = ex.submit(boot, disk, driver, ["mode=report", f"base={r['base'] or 0}", f"size={size}"], 600, "whpx", stop)
        first = run([w[1] for w in ways])
        rep = reading.result()
    res = {"request": q, "index": i, "location": None, "how": None, "hits": 0, "tries": repeats, "stack": rep["stack"]}
    if rep["bugcheck"]:
        v = [int(x, 16) for x in rep["bugcheck"].split()]
        res["bugcheck"], res["bugcheck_text"] = hex(v[0]), BUGCHECKS.get(v[0], "Systemabsturz")
        if r["base"]:
            b = int(r["base"], 16)
            res["location"] = next((f"+{x - b:#x}" for x in v[1:] if b <= x < b + size), None)
        if not res["location"] and rep["stack"]:
            res["location"] = rep["stack"][0] + " (aus dem Aufrufstapel)"
    for (key, lines, text), ok in zip(ways, first):
        if ok:
            say(f"I'll be back: Absturz wiederholt durch {text}, wird {repeats}-mal geprüft")
            got = [x for x in run([lines] * (repeats - 1)) if x is not None]
            res |= {"how": key, "how_text": text, "hits": 1 + sum(got), "tries": 1 + len(got), "repro": lines}
            break
    if res["how"] in ("folge", "ganz"):
        ids = reduce(common, back if res["how"] == "folge" else 0, i, run, say)
        lines = common + ["idx=" + ",".join(map(str, ids))]
        got = [x for x in run([lines] * repeats) if x is not None]
        if sum(got) >= max(2, len(got) / 2):
            res |= {"how": "kette", "how_text": f"eine Verkettung von {len(ids)} Schritten", "hits": sum(got), "tries": len(got), "repro": lines,
                    "steps": [show(t, common, x) for x in ids[:12]], "step_count": len(ids)}
    if res["how"] == "einzeln" and q["in_size"] and not q["ptr"]:
        res["request"] = shrink(q, run, say)
        res["original"] = q["data"]
    return res


def controls(f, codes, pool, driver, say, stop):
    """Control tests: what causes the crash and what does not?"""
    say("Gegenproben laufen: Liegt es wirklich an dieser Anfrage?")
    code, others = f["request"]["code"], [c for c in codes if int(c, 16) != int(f["request"]["code"], 16)]
    tests = []
    if plain := plain_image():
        tests.append(("normal", "Windows ohne Driver Verifier, also unter normalen Bedingungen", f["repro"], plain))
        # without monitoring the bug often shows only after many attempts, hence two additional long runs
        tests.append(("normal", "", [raw(f["request"]), "start=0", "count=20000"], plain))
        tests.append(("normal", "", ["seed=79", f"codes={code}", "sizes=" + ",".join(map(str, sorted({0, 4, 8, 16, 32, 64, 256, 1024, 4096, f["request"]["in_size"], f["request"]["out_size"]}))), "start=0", "count=20000"], plain))
    tests.append(("lang", "Derselbe Anfragecode mit langer Eingabe (4096 Bytes)", ["seed=77", f"codes={code}", "sizes=4096", "start=0", "count=5000"], None))
    if others:
        tests.append(("andere", "Alle anderen Anfragecodes, ohne den auffälligen", ["seed=78", "codes=" + ",".join(others), "sizes=0,4,16,64,512,4096", "start=0", "count=5000"], None))
    tests.append(("leer", "Treiber laden und nur eine unbekannte Anfrage senden", ["raw=0,0,0,", "start=0", "count=1"], None))
    got = many([(t[2], t[3]) for t in tests], pool, driver, stop)
    out = {}
    for (key, text, *_), g in zip(tests, got):  # several runs of the same control test: one crash is enough
        c = out.setdefault(key, {"key": key, "text": text, "crash": g})
        c["crash"] = True if g or c["crash"] else None if None in (g, c["crash"]) else False
    return list(out.values())


def confirm_leaks(leaks, pool, driver, say, stop):
    """Real addresses change with every boot. Only what differs across three fresh VMs is confirmed."""
    say("Mögliche Kernel-Adressen gefunden, Gegenprobe in frischen VMs")
    out = []
    for x in leaks[:4]:
        with concurrent.futures.ThreadPoolExecutor(3) as ex:
            runs = list(ex.map(lambda _: pool.run(driver, [raw(x["request"]), "start=0", "count=5"], 300, stop)[0], range(3)))
        seen = [next((y["value"] for y in r["leaks"] if y["offset"] == x["offset"]), None) for r in runs]
        x["confirmed"] = None not in seen and len(set(seen)) > 1
        x["runs"] = sum(v is not None for v in seen)
        if x["confirmed"] or None in seen:  # same value in every VM: not an address
            out.append(x)
    return out


def fit(sizes, codes):
    """As many sizes as fit so that every request code gets its turn. The first ones matter most."""
    return sorted(sizes[:max(6, min(60, int((60000 / 2 / codes) ** 0.5)))])


def close(spots):
    """Input sizes just before, at and after every suspicious position. Positions may count bytes or fields."""
    out = [0, 1, 8] if spots else []
    for width in (1, 4, 8, 2):
        for p in spots:
            out += [n for n in (p["position"] * width, p["position"] * width + width, p["position"] * width - 1) if 0 <= n <= 4096]
    return list(dict.fromkeys(out))


def judge_spots(spots, sent, seen, measured=None):
    """State of each suspicious spot. Reached means: the function demonstrably ran during the test. Without a probe it stays unknown (None)."""
    out = []
    for p in spots:
        a = int(p["offset"], 16)
        inside = lambda group: any(a <= b < a + p.get("size", 0) for b in group)
        ran = None if seen is None or (measured is not None and not inside(measured)) else inside(seen)
        out.append({"offset": p["offset"], "position": p["position"], "tested": bool(sent), "reached": ran})
    return out


LEARNED = 60000  # the fast phase counts from here on, so that it may use everything learned
LEARN_FROM = 20000  # "Short" skips learning


def campaign(driver, ioctls, numbers=(), count=20000, repeats=10, limit=3600, say=lambda t: None, stop=lambda: False, max_finds=3, blocks=(), patterns=(), code=None):
    if not ready():
        return {"verdict": "Nicht testbar", "why": "Die Test-VM ist noch nicht eingerichtet. Das geht unter „Einrichtung“."}
    if not ioctls:
        return {"verdict": "Nicht testbar", "why": "Es wurden keine Anfragecodes gefunden."}
    with tempfile.TemporaryDirectory(prefix="holyvm", ignore_cleanup_errors=True) as t:
        pool = Pool(t)
        try:
            return _campaign(driver, ioctls, numbers, count, repeats, limit, say, stop, max_finds, t, pool, blocks, patterns, code or {})
        finally:
            pool.close()


def _campaign(driver, ioctls, numbers, count, repeats, limit, say, stop, max_finds, t, pool, blocks=(), patterns=(), code=None):
    spots, seen, measured = [p for p in patterns if not p.get("neither")], None, None
    hot = close(spots)
    near = [n for x in numbers for n in (x - 1, x, x + 1) if 0 <= n <= 4096]
    codes, finds, sent, accepted, devices, leaks, reached, learned = list(ioctls), [], 0, 0, [], {}, set(), None
    pnp, doubt = False, ""
    out = lambda verdict, why, **k: {"verdict": verdict, "why": why, "requests": sent, "accepted": accepted, "devices": devices, "codes": len(ioctls), "codes_ok": len(reached), "suspects": judge_spots(spots, sent, seen, measured), "pnp": pnp,
                                    "leaks": list(leaks.values())} | k
    while codes and len(finds) < max_finds and not stop():
        seed = secrets.randbits(32)
        sizes = list(dict.fromkeys([0, 4, 8, 16, 32, 64, 256, 1024, 4096] + near))[:50]
        # random sizes fill the gaps, so that every run also tries something new
        while len(sizes) < 60:
            n = secrets.randbelow(256) if len(sizes) % 4 else secrets.randbelow(4096)
            if n not in sizes:
                sizes.append(n)
        common = [f"seed={seed}", "codes=" + ",".join(codes), "sizes=" + ",".join(map(str, sorted(sizes)))]
        if numbers:
            common.append("nums=" + ",".join(map(str, numbers)))
        common += [f"field={at},{w},{v % 2 ** 64}" for at, w, v in code.get("fields", ())]
        combos, pick = [], []
        for phase in ("grid", *(["verdacht"] if hot else []), "gezielt", "ablauf", "gleichzeitig") + (("lernen", "gelernt") if blocks and count >= LEARN_FROM else ()):
            if phase == "grid":
                say("Vortasten: Welche Anfragen nimmt der Treiber an?")
                few = fit(sizes, len(codes))
                lines, n = [x for x in common if not x.startswith("sizes=")] + ["sizes=" + ",".join(map(str, few)), "grid=1"], len(codes) * len(few) ** 2 * 2
            elif phase == "verdacht":
                say(f"{len(spots)} verdächtige Stellen aus dem Code werden gezielt nachgeprüft")
                few = fit(hot, len(codes))
                lines, n = [x for x in common if not x.startswith("sizes=")] + ["sizes=" + ",".join(map(str, few)), "grid=1"], len(codes) * len(few) ** 2 * 2
            elif phase in ("ablauf", "gleichzeitig"):
                if not accepted:
                    continue
                say("Verkettungen werden gesucht: Reihenfolgen und Neuverbinden" if phase == "ablauf" else "Verkettungen werden gesucht: gleichzeitige Anfragen")
                lines, n = common + [f"combo={c}" for c in pick] + ["chain=1"] + (["threads=4"] if phase == "gleichzeitig" else []), count
            elif phase == "lernen":
                long = count >= 100000
                say("Der Fuzzer lernt, welche Anfragen neuen Code erreichen")
                lines, n = common + [f"combo={c}" for c in pick], LEARNED if long else 30000
            elif phase == "gelernt":
                if not learned or not learned["news"]:
                    continue
                say(f"{len(learned['news'])} Anfragen haben neuen Code erreicht, ihre Varianten werden jetzt schnell getestet")
                lines, n = learned["lines"], max(count, 100000) if "sent" in learned else count
            else:
                say(f"{len(combos)} passende Kombinationen gefunden, jetzt wird gezielt beschossen")
                pick = combos if len(combos) <= 1000 else secrets.SystemRandom().sample(combos, 1000)
                lines, n = common + [f"combo={c}" for c in pick], count
            if phase == "lernen":
                import cover  # cover uses fuzz, hence the late import
                try:
                    learned = cover.learn_fast(driver, code, lines, t, pool, 400000 if long else 100000, 1200 if long else 300, stop, say)
                    sent += learned["sent"]
                except (RuntimeError, OSError, KeyError, subprocess.SubprocessError, pefile.PEFormatError) as e:
                    say(f"Schnelles Lernen ist bei diesem Treiber nicht möglich, es geht langsamer weiter. {e}")
                    learned = cover.learn_together(driver, blocks, lines, t, n, 2400 if long else 600, stop, say)
                lines, r, disk = learned["lines"], learned["result"], learned["disk"]
                measured = set(learned["measured"]) if "measured" in learned else None
                seen = (measured or set(blocks)) - set(learned["missed"]) if learned["total"] else None
                if not crashed(r):
                    if not learned["total"] or r["last"] is None:
                        learned = None  # the learning run did not happen, the other results stay valid
                        say("Die Lernphase konnte nicht starten und wurde übersprungen")
                    continue  # running out of time is normal here, what was learned counts
            else:
                quick = [] if phase == "gleichzeitig" else ["marks=1"]  # fast log, the driver itself stays unmodified
                r, disk = pool.run(driver, lines + quick + [f"start={LEARNED if phase == 'gelernt' else 0}", f"count={n}"], limit, stop)
            devices = r["devices"] or devices
            pnp = pnp or r["pnp"]
            if r["last"] is None and not finds:
                why = (r["error"] or (f"Der Treiber startet in der VM nicht (Fehler {r['noload']})." if r["noload"] else None)
                       or ("Der Treiber stürzt schon beim Start mit dem vorgetäuschten Gerät ab. Das zählt nicht als Fund, er braucht vermutlich echte Hardware." if crashed(r) and r["pnpstep"] else None)
                       or ("Der Treiber nimmt das vorgetäuschte Gerät nicht an, er braucht vermutlich echte Hardware." if r["pnpfail"] else None)
                       or ("Der Treiber bietet kein ansprechbares Gerät an." if r["nodevice"] else None)
                       or ("Die VM kam nicht bis zur ersten Anfrage." if r["hello"] else "Die Test-VM hat nicht geantwortet."))
                return out("Nicht testbar", why)
            sent += n if r["done"] else max(1, (r["last"] or 0) + 1 - (LEARNED if phase == "gelernt" else 0))  # the last log entry lags a little
            accepted += int(r["accepted"] or 0)
            reached.update(int(c.split(",")[0]) for c in r["combos"])
            for x in r["leaks"]:
                spot = leaks.setdefault((x["code"], x["offset"]), {"code": x["code"], "offset": x["offset"], "kind": x["kind"], "count": 0,
                                                                   "user": any(w == "user" for w, _ in devices), "request": show(t, lines, x["i"])})
                spot["count"] += 1
            if crashed(r):
                break
            if not r["done"]:
                if finds:
                    codes = []
                    break
                return out("Unvollständig", "Der Test wurde abgebrochen oder eine Anfrage hängt.")
            combos = list(dict.fromkeys(combos + r["combos"]))
        if not crashed(r) or stop():
            break
        f = investigate(r, disk, driver, lines, r["last"], repeats, t, pool, say, stop, phase == "gleichzeitig")
        f["user"] = any(w == "user" for w, _ in devices)
        if phase == "lernen" and "sent" in learned and not f["hits"]:
            doubt = " Beim Lernen stürzte nur die Kopie mit Messpunkten ab, das Original nicht. Das zählt nicht als Fund."
            break
        finds.append(f)
        codes = [c for c in codes if int(c, 16) != int(f["request"]["code"], 16)]
        if codes and len(finds) < max_finds:
            say("Es wird mit den übrigen Anfragecodes weitergesucht")
    if finds:
        # the same bug check at the same place counts as one bug
        unique = {}
        for f in finds:
            unique.setdefault((f.get("bugcheck"), f["location"] or f["request"]["code"]), f)
        finds = sorted(unique.values(), key=lambda f: -f["hits"])
        best = finds[0]
        if best["hits"] >= max(2, best["tries"] / 2):
            best["controls"] = controls(best, list(ioctls), pool, driver, say, stop)
            return out("Fehler bestätigt", f"Absturz durch {best['how_text']}: {best['hits']} von {best['tries']} Wiederholungen.", finds=finds, **best)
        return out("Starker Hinweis", "Ein Absturz trat auf, ließ sich aber nicht zuverlässig wiederholen.", finds=finds, **best)
    solid = [x for x in leaks.values() if x["count"] >= 2]
    if solid:
        solid = confirm_leaks(solid, pool, driver, say, stop)
        leaks = {(x["code"], x["offset"]): x for x in solid}
    if sure := [x for x in solid if x["confirmed"]]:
        return out("Fehler bestätigt", f"Der Treiber verrät in seinen Antworten Kernel-Adressen ({len(sure)} Stellen, in 3 von 3 frischen VMs). Das hebelt den Schutz KASLR aus.")
    if solid:
        return out("Starker Hinweis", f"Der Treiber verrät in seinen Antworten Kernel-Adressen ({len(solid)} Stellen). Das hebelt den Schutz KASLR aus.")
    if not accepted:
        return out("Unvollständig", f"Der Treiber hat alle {sent} Anfragen abgelehnt. Der Test sagt deshalb kaum etwas aus.")
    return out("Nichts gefunden", f"{sent} Anfragen ohne Absturz, {accepted} davon angenommen. Das ist keine Garantie.{doubt}")
