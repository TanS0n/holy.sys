"""Builds the test VM: installs Windows without clicks, then enables the monitoring."""
import os, re, shutil, subprocess, sys, time
import paths
import fuzz


def install(iso, say=print, stop=lambda: False, limit=5400):
    final = fuzz.image()
    if os.path.exists(final):
        raise RuntimeError("Es gibt schon eine Test-VM.")
    folder = os.path.dirname(final)
    os.makedirs(folder, exist_ok=True)
    disk, log = final + ".neu", os.path.join(folder, "setup.log")
    for p in (disk, log):
        if os.path.exists(p):
            os.remove(p)
    try:
        windows(iso, disk, log, say, stop, limit)
        say("Zweite Fassung ohne Überwachung wird angelegt")
        shutil.copyfile(disk, fuzz.plain_path())
        say("Überwachung wird eingeschaltet")
        fuzz.prepare(disk)
        os.replace(disk, final)
    finally:
        if os.path.exists(disk):  # cancelled: leave nothing half-finished behind
            os.remove(disk)
    say("Test-VM ist fertig.")


def windows(iso, disk, log, say, stop, limit):
    subprocess.run([fuzz.qemu("qemu-img"), "create", "-q", "-f", "qcow2", disk, "40G"], check=True, creationflags=paths.NOWIN)
    cmd = fuzz.command(disk, paths.base("vm", "setup"), log, "whpx")
    cmd.remove("-no-reboot")
    cmd += ["-drive", f"file={iso.replace(',', ',,')},media=cdrom,readonly=on", "-boot", "order=cd"]
    errors = log + ".err"
    with open(errors, "w+b") as err:
        p = fuzz.guard(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=err, creationflags=paths.NOWIN))
        start, told = time.time(), -1
        try:
            while p.poll() is None:
                minutes = int(time.time() - start) // 60
                if stop():
                    raise RuntimeError("Abgebrochen.")
                if minutes * 60 > limit:
                    raise RuntimeError("Die Installation hat zu lange gedauert.")
                if minutes >= 10 and os.path.getsize(disk) < 100 * 2 ** 20:  # setup is waiting for a click
                    raise RuntimeError("Windows lässt sich aus dieser Datei nicht von selbst installieren. Bitte die Testversion „Windows 11 IoT Enterprise LTSC“ (Englisch, 64 Bit) nehmen.")
                if minutes != told:
                    told = minutes
                    say(f"Windows wird in der Test-VM installiert, seit {minutes} Minuten. Meist dauert es 15 bis 40 Minuten")
                time.sleep(2)
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()
            p.stdin.close()
        err.seek(0)
        why = err.read().decode(errors="replace")[-400:]
    os.remove(errors)
    text = open(log, errors="replace").read() if os.path.exists(log) else ""
    if not re.search(r"^READY", text, re.M):
        raise RuntimeError("Installation nicht abgeschlossen. " + why)


if __name__ == "__main__":
    install(os.path.abspath(sys.argv[1]))
