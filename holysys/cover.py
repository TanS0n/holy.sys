"""Code coverage: sets one-shot breakpoints on basic blocks through QEMU's debug interface."""
import concurrent.futures, glob, hashlib, json, os, re, secrets, shutil, socket, struct, subprocess, tempfile, threading, time
import fuzz, instrument, paths


class Gdb:
    def __init__(self, port, timeout=20):
        end = time.time() + timeout
        while True:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), 5)
                break
            except OSError:
                if time.time() > end:
                    raise
                time.sleep(0.2)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b""

    def send(self, text):
        b = text.encode()
        self.s.sendall(b"$" + b + b"#%02x" % (sum(b) & 255))

    def recv(self, timeout):
        self.s.settimeout(timeout)
        while True:
            if m := re.search(rb"\$([^#]*)#..", self.buf, re.S):
                self.buf = self.buf[m.end():]
                self.s.sendall(b"+")
                return m[1].decode("latin1")
            data = self.s.recv(65536)
            if not data:
                raise ConnectionError("Verbindung zur VM beendet")
            self.buf += data

    def ask(self, text, timeout=20):
        self.send(text)
        return self.recv(timeout)


class Coverage(threading.Thread):
    """Waits for the driver to load, places the marks and maps hits to requests."""

    def __init__(self, port, serial, blocks):
        super().__init__(daemon=True)
        self.port, self.serial, self.blocks = port, serial, blocks
        self.hits, self.placed, self.error, self.stop = {}, 0, None, False

    def log(self):
        try:
            with open(self.serial, "rb") as f:
                return f.read().decode("ascii", "replace")
        except OSError:
            return ""

    def last(self):
        try:
            with open(self.serial, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 400))
                m = re.findall(rb"^R (\d+)", f.read(), re.M)
                return int(m[-1]) if m else -1
        except OSError:
            return -1

    def run(self):
        try:
            while not self.stop and not (m := re.search(r"^BASE (0x[0-9a-f]+)", self.log(), re.M)):
                time.sleep(0.2)
            if self.stop:
                return
            base = int(m[1], 16)
            g = Gdb(self.port)
            g.ask("?")
            open_ = {}
            for off in self.blocks:
                if g.ask(f"Z0,{base + off:x},1") == "OK":
                    open_[base + off] = off
            self.placed = len(open_)
            feed = int(m[1], 16) if (m := re.search(r"^FEED (0x[0-9a-f]+)", self.log(), re.M)) else 0
            g.send("c")
            while not self.stop:
                try:
                    r = g.recv(1)
                except TimeoutError:
                    continue
                if r[:1] not in "TS":
                    break
                if t := re.search(r"thread:([0-9a-fp.]+)", r):
                    g.ask("Hg" + t[1])
                rip = struct.unpack_from("<Q", bytes.fromhex(g.ask("g")[256:272]))[0]
                at = rip if rip in open_ else rip - 1
                if at in open_:
                    g.ask(f"z0,{at:x},1")
                    self.hits[open_.pop(at)] = self.last()
                    if feed or (m := re.search(r"^FEED (0x[0-9a-f]+)", self.log(), re.M)):
                        feed = feed or int(m[1], 16)
                        g.ask(f"M{feed:x},4:01000000")  # tell the agent in the VM: this request was new
                g.send("c")
        except (OSError, ConnectionError, ValueError, struct.error) as e:
            self.error = None if self.placed and isinstance(e, (ConnectionError, OSError)) else repr(e)


def frozen(folder, say=lambda t: None, stop=lambda: False):
    """Image of a slow VM that has already booted. Created once, then resumed within seconds."""
    base, h = fuzz.image(), hashlib.sha256()
    with open(fuzz.agent(), "rb") as f:
        h.update(f.read())
    q = os.stat(fuzz.qemu("qemu-system-x86_64"))
    h.update(repr((os.path.abspath(base), os.path.getmtime(base), os.path.getsize(base), q.st_size, q.st_mtime)).encode())
    path = os.path.join(os.path.dirname(base), f"langsam-{h.hexdigest()[:16]}.qcow2")
    if os.path.isfile(path):
        return path
    if shutil.disk_usage(os.path.dirname(base)).free < 8 * 2 ** 30:
        return None
    say("Einmalige Vorbereitung für das Lernen, das dauert etwa 6 Minuten")
    disk = fuzz.overlay(folder)
    m, end = fuzz.Machine(folder, disk, accel="tcg", wait=True), time.time() + 1800
    try:
        while "WAITING" not in m.text() and m.p.poll() is None and time.time() < end and not stop():
            time.sleep(1)
        if "WAITING" not in m.text():
            return None
        time.sleep(3)
        m.ask("human-monitor-command", wait=600, **{"command-line": "savevm start"})
        if "start" not in str(m.ask("human-monitor-command", **{"command-line": "info snapshots"}).get("return")):
            return None
        m.ask("quit")
        m.p.wait(60)
    except subprocess.TimeoutExpired:
        return None
    finally:
        m.kill()
        m.err.close()
    for old in glob.glob(os.path.join(os.path.dirname(base), "langsam-*.qcow2")):  # outdated versions
        try:
            os.remove(old)
        except OSError:
            pass
    shutil.copyfile(disk, path + ".teil")
    os.replace(path + ".teil", path)
    return path


def start(driver, lines, port, folder, say=lambda t: None, stop=lambda: False):
    """Starts the slow VM with its debug interface, from the frozen state if possible."""
    gdb = ["-gdb", f"tcp:127.0.0.1:{port}"]
    if ice := frozen(folder, say, stop):
        disk = os.path.join(folder, secrets.token_hex(4) + ".qcow2")
        shutil.copyfile(ice, disk)
        m = fuzz.Machine(folder, disk, accel="tcg", wait=True, extra=["-loadvm", "start", *gdb])
        if m.ask("query-status").get("return", {}).get("running") and m.give(driver, lines):
            return m
        m.kill()
        m.err.close()
    return fuzz.Machine(folder, fuzz.overlay(folder), driver, lines, "tcg", extra=gdb)


def learn(driver, blocks, common, folder, count=20000, limit=2400, stop=lambda: False, say=lambda t: None):
    """Learning run in slow mode: remembers requests that reach new code and keeps varying them."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    lines = common + ["learn=1"]
    m = start(driver, lines + ["live=1", "wait=20", "start=0", f"count={count}"], port, folder, say, stop)
    c = Coverage(port, m.serial, blocks)
    c.start()
    try:
        r = m.finish(limit, stop)
    finally:
        c.stop = True
        m.kill()
        m.err.close()
    text = m.text()
    c.join(5)
    news = [int(x) for x in re.findall(r"^NEW (\d+)", text, re.M)]
    return {"news": news, "hit": len(c.hits), "total": c.placed, "missed": sorted(set(blocks) - set(c.hits)), "result": r, "disk": m.disk,
            "crash": fuzz.crashed(r), "lines": lines + (["news=" + ",".join(map(str, news))] if news else [])}


def memory_file(driver):
    with open(driver, "rb") as f:
        return paths.data("gelernt", hashlib.sha256(f.read()).hexdigest() + ".json")


def remembered(driver):
    """Useful requests from earlier runs with exactly this driver. They stay on this PC."""
    try:
        with open(memory_file(driver), encoding="utf-8") as f:
            return [x for x in json.load(f) if isinstance(x, str) and re.fullmatch(r"0x[0-9a-f]+,\d+,\d+,[0-9a-f]*", x)][:KEEP]
    except (OSError, ValueError):
        return []


def remember(driver, corpus):
    path = memory_file(driver)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".teil", "w", encoding="utf-8") as f:
            json.dump(corpus, f)
        os.replace(path + ".teil", path)
    except OSError:
        pass


KEEP = 400  # requests kept per driver, the agent in the VM has room for 512


def learn_fast(driver, code, common, folder, pool, count, limit, stop=lambda: False, say=lambda t: None, rounds=3):
    """Learns in fast VMs. The driver copy reports which blocks were reached, and all VMs share their knowledge after each round."""
    copy = os.path.join(folder, "messung-" + secrets.token_hex(4) + ".sys")
    blocks = instrument.build(driver, code["spots"], copy)
    corpus, covered, sent, end = remembered(driver), set(), 0, time.time() + limit
    if corpus:
        say(f"{len(corpus)} nützliche Anfragen aus früheren Läufen werden weiterbenutzt")
    team = max(1, min(3, (os.cpu_count() or 4) // 5, int(fuzz.free_gb() // 4)))
    for n in range(rounds):
        found, known = threading.Event(), [f"known={x}" for x in corpus]

        def one(k):
            lines = [f"seed={int(x[5:]) + 1000 * n + k}" if x.startswith("seed=") else x for x in common] + known + ["learn=1"]
            r, disk = pool.run(copy, lines + ["live=1", "marks=1", "start=0", f"count={count}"], max(30, end - time.time()), lambda: stop() or found.is_set())
            if fuzz.crashed(r):
                found.set()
            return lines, r, disk
        with concurrent.futures.ThreadPoolExecutor(team) as ex:
            runs = list(ex.map(one, range(team)))
        if not any(r["marks"] for _, r, _ in runs):
            r = runs[0][1]
            raise RuntimeError("Die schnelle Messung kam nicht zustande. " + str(r["nocov"] or r["error"] or r["noload"] or ""))
        for lines, r, _ in runs:
            sent += (r["last"] or 0) + 1
            full = lines + ([news] if (news := "news=" + ",".join(map(str, r["news"]))) != "news=" else [])
            for i, ks in r["cov"]:
                new = {blocks[k] for k in ks if k < len(blocks)} - covered
                if not new:
                    continue
                covered |= new
                if i >= len(known) and len(corpus) < KEEP:
                    q = fuzz.show(folder, full, i)
                    corpus.append(f"{q['code']},{q['in_size']},{q['out_size']},{q['data']}")
        remember(driver, corpus)
        out = {"hit": len(covered), "total": len(blocks), "missed": sorted(set(blocks) - covered), "sent": sent, "corpus": len(corpus), "measured": blocks, "team": team, "crash": False,
               "lines": common + [f"known={x}" for x in corpus] + ["learn=1"], "result": runs[0][1], "disk": runs[0][2], "news": corpus}
        for lines, r, disk in runs:
            if fuzz.crashed(r):
                full = lines + (["news=" + ",".join(map(str, r["news"]))] if r["news"] else [])
                return out | {"crash": True, "lines": full, "result": r, "disk": disk}
        say(f"Lernrunde {n + 1}: {len(covered)} von {len(blocks)} messbaren Blöcken erreicht")
        if stop() or time.time() > end - 30:
            break
    return out


def learn_together(driver, blocks, common, folder, count, limit, stop=lambda: False, say=lambda t: None):
    """Several slow VMs learn at the same time with different seeds. The first crash stops all of them."""
    frozen(folder, say, stop)  # up front, so that not every VM starts the preparation itself
    team = max(1, min(3, (os.cpu_count() or 4) // 5, int(fuzz.free_gb() // 4)))
    found = threading.Event()

    def one(k):
        lines = [f"seed={int(x[5:]) + k}" if x.startswith("seed=") else x for x in common]
        r = learn(driver, blocks, lines, folder, count, limit, lambda: stop() or found.is_set(), say)
        if r["crash"]:
            found.set()
        return r
    with concurrent.futures.ThreadPoolExecutor(team) as ex:
        runs = list(ex.map(one, range(team)))
    best = max(runs, key=lambda r: (r["crash"], r["hit"], len(r["news"])))
    missed = set.intersection(*([set(r["missed"]) for r in runs if r["total"]] or [set(blocks)]))
    return best | {"missed": sorted(missed), "total": max(r["total"] for r in runs), "team": team}


def measure(driver, code, count=3000, limit=3600, stop=lambda: False):
    """Measures in slow software mode how many reachable blocks the requests really execute."""
    if not code["ioctls"] or not code.get("blocks"):
        raise RuntimeError("Dieser Treiber hat keine messbaren Anfragen.")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    near = [n for x in code["numbers"] for n in (x - 1, x, x + 1) if 0 <= n <= 4096]
    lines = ["seed=5", "wait=20", "codes=" + ",".join(code["ioctls"]), "sizes=" + ",".join(map(str, sorted(set([0, 4, 8, 16, 32, 64, 256, 1024, 4096] + near))[:60]))]
    if code["numbers"]:
        lines.append("nums=" + ",".join(map(str, code["numbers"])))
    with tempfile.TemporaryDirectory(prefix="holyvm", ignore_cleanup_errors=True) as t:
        m = start(driver, lines + ["start=0", f"count={count}"], port, t, stop=stop)
        c = Coverage(port, m.serial, code["blocks"])
        c.start()
        try:
            r = m.finish(limit, stop)
        finally:
            c.stop = True
            m.kill()
            m.err.close()
        c.join(5)
    if not c.placed:
        raise RuntimeError("Die Messung konnte nicht starten. " + (c.error or r["error"] or "Der Treiber lief in der VM nicht."))
    n, missed = len(c.hits), sorted(set(code["blocks"]) - set(c.hits))
    pct = round(100 * n / c.placed)
    text = (f"Erreicht: {pct} Prozent ({n} von {c.placed} Code-Blöcken)\nGesendete Anfragen: {(r['last'] or 0) + 1}\n"
            + ("Der Treiber ist bei der Messung abgestürzt.\n" if fuzz.crashed(r) else "")
            + "Nicht erreichter Code wurde auch nicht geprüft.\n\nNicht erreicht: " + (", ".join(hex(x) for x in missed[:200]) or "-"))
    return {"percent": pct, "hit": n, "total": c.placed, "missed": missed, "text": text}
