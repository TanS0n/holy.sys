"""Places coverage probes in a copy of the driver. The copy runs in the test VM only, the original stays unmodified."""
import base64, os, struct, subprocess
import pefile
import paths

HEAD = 16  # signature and count in front of the coverage bytes
# Signed with a throwaway key. It is deleted right away, no certificate is installed on the PC.
SIGN = """$ErrorActionPreference='Stop'
$p=New-Object Security.Cryptography.CngKeyCreationParameters
$p.Parameters.Add((New-Object Security.Cryptography.CngProperty('Length',[BitConverter]::GetBytes(2048),'None')))
$k=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,('HolySys-'+[guid]::NewGuid()),$p)
try {
 $rsa=New-Object Security.Cryptography.RSACng($k)
 $r=New-Object Security.Cryptography.X509Certificates.CertificateRequest('CN=Holy.sys Test-VM',$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 $o=New-Object Security.Cryptography.OidCollection
 [void]$o.Add((New-Object Security.Cryptography.Oid('1.3.6.1.5.5.7.3.3')))
 $r.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($o,$true)))
 $c=$r.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1),[DateTimeOffset]::Now.AddYears(10))
 $s=Set-AuthenticodeSignature -FilePath $env:HOLY_SIGN -Certificate $c -HashAlgorithm SHA256
 if(-not $s.SignerCertificate){ throw $s.StatusMessage }
} finally { $k.Delete() }"""


def sign(path):
    shell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"HOLY_SIGN": os.path.abspath(path)}
    p = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(SIGN.encode("utf-16-le")).decode()],
                       capture_output=True, text=True, errors="replace", env=env, stdin=subprocess.DEVNULL, timeout=120, creationflags=paths.NOWIN)
    if p.returncode:
        raise RuntimeError("Die Treiberkopie ließ sich nicht signieren. " + p.stderr[-400:])


def _moved(code, target, old, new):
    """Instruction at its new address. RIP-relative accesses are recalculated, otherwise None."""
    if target < 0:
        return code
    want = struct.pack("<i", target - (old + len(code)))
    if code.count(want) != 1:
        return None
    return code.replace(want, struct.pack("<i", target - (new + len(code))))


def build(driver, spots, out):
    """Writes the instrumented copy and returns the measured blocks in the order of the coverage bytes."""
    pe = pefile.PE(driver, fast_load=True)
    if pe.FILE_HEADER.Machine != 0x8664:
        raise RuntimeError("Nur 64-Bit-Treiber lassen sich messen.")
    opt, last = pe.OPTIONAL_HEADER, pe.sections[-1]
    table = last.get_file_offset() + 40
    if table + 80 > min(s.PointerToRawData for s in pe.sections if s.PointerToRawData) or any(pe.__data__[table:table + 80]):
        raise RuntimeError("Im Treiber ist kein Platz für Messpunkte.")
    up = lambda n, a: (n + a - 1) // a * a
    data = bytearray(pe.__data__[:max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)])
    measure = up(last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData), opt.SectionAlignment)
    wanted = sorted((int(b), at, parts) for b, (at, parts) in spots.items())
    msize = HEAD + len(wanted)
    code_rva, code, blocks, used = measure + up(msize, opt.SectionAlignment), bytearray(), [], set()
    for block, at, parts in wanted:
        n = sum(p[0] for p in parts)
        if used & set(range(at, at + n)):
            continue
        off, here = pe.get_offset_from_rva(at), code_rva + len(code)
        piece = b"\xc6\x05" + struct.pack("<i", measure + HEAD + len(blocks) - (here + 7)) + b"\x01"  # set the coverage byte, does not change any flags
        pos = at
        for length, target in parts:
            ins = _moved(bytes(data[off + pos - at:off + pos - at + length]), target, pos, here + len(piece))
            if ins is None:
                break
            piece, pos = piece + ins, pos + length
        if pos != at + n:
            continue
        piece += b"\xe9" + struct.pack("<i", pos - (here + len(piece) + 5))
        code += piece
        data[off:off + n] = b"\xe9" + struct.pack("<i", here - (at + 5)) + b"\x90" * (n - 5)
        used |= set(range(at, pos))
        blocks.append(block)
    if not blocks:
        raise RuntimeError("Im Treiber gibt es keine Stelle für Messpunkte.")
    raw = up(len(data), opt.FileAlignment)
    data += bytes(raw - len(data))
    for k, (name, rva, body, flags) in enumerate(((b".holyd", measure, b"HOLYMAP1" + struct.pack("<Q", len(blocks)) + bytes(len(wanted)), 0xC8000040),
                                                  (b".holyc", code_rva, bytes(code), 0x68000020))):
        size = up(len(body), opt.FileAlignment)
        data[table + 40 * k:table + 40 * k + 40] = struct.pack("<8sIIIIIIHHI", name, len(body), rva, size, len(data), 0, 0, 0, 0, flags)
        data += body + bytes(size - len(body))
    new = pefile.PE(data=bytes(data), fast_load=True)
    new.FILE_HEADER.NumberOfSections += 2
    new.OPTIONAL_HEADER.SizeOfImage = up(code_rva + len(code), opt.SectionAlignment)
    new.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = new.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = 0  # the old signature is no longer valid
    new.OPTIONAL_HEADER.CheckSum = 0
    whole = pefile.PE(data=bytes(new.write()), fast_load=True)
    whole.OPTIONAL_HEADER.CheckSum = whole.generate_checksum()
    with open(out, "wb") as f:
        f.write(whole.write())
    sign(out)
    return blocks
