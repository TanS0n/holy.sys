# Builds both programs. Parts of Qt that Holy.sys does not use are left out.
import os
R = SPECPATH
S = os.path.join(R, "holysys")
from PyInstaller.utils.hooks import collect_all
data = [(os.path.join(S, a), b) for a, b in (("lists.json", "."), ("ghidra", "ghidra"), ("vm/agent.exe", "vm"), ("vm/holycov.sys", "vm"), ("vm/setup", "vm/setup"), ("lang", "lang"))]
if os.environ["TEIL"] == "gui":
    d, b, h = collect_all("uefi_firmware")
    a = Analysis([os.path.join(S, "gui.py")], pathex=[S], datas=data + d, binaries=b, hiddenimports=h, excludes=["PySide6.QtNetwork", "tkinter"])
    drop = ("opengl32sw.dll", "qt6network.dll", "qt6svg.dll", "qt6pdf.dll", "qdirect2d.dll", "qtiff.dll", "qwebp.dll", "qsvg.dll", "qsvgicon.dll", "qpdf.dll")
    a.binaries = [x for x in a.binaries if os.path.basename(x[0]).lower() not in drop]
    a.datas = [x for x in a.datas if "translations" not in x[0].lower()]
    EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, name="HolySys", console=False, upx=False)
else:
    a = Analysis([os.path.join(S, "cli.py")], pathex=[S], datas=data, excludes=["PySide6", "tkinter"])
    EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, name="holy", console=True, upx=False)
