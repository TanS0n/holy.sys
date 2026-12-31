# Third-party components

The MIT license covers the code of Holy.sys itself. These parts keep their own licenses:

| Component | Used for | License |
|---|---|---|
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | list of known vulnerable drivers (`lists.json`) | Apache-2.0 |
| [PySide6 / Qt](https://doc.qt.io/qtforpython-6/licenses.html) | user interface, contained in `HolySys.exe` | LGPL-3.0 |
| [pefile](https://github.com/erocarrera/pefile) | reading PE files | MIT |
| [uefi_firmware](https://github.com/theopolis/uefi-firmware-parser) | reading BIOS files, contained in `HolySys.exe` | MIT (see its LICENSE and AUTHORS) |
| [Python](https://docs.python.org/3/license.html) | contained in both `.exe` files | PSF |
| [PyInstaller](https://pyinstaller.org/en/stable/license.html) | building the `.exe` files | GPL-2.0 with an exception for bundled programs |

`lists.json` also contains entries derived from Microsoft's vulnerable driver blocklist.
Ghidra, Java, QEMU and Windows are not included. Holy.sys can download Ghidra, Java and QEMU from their official sources after you agree. Their own terms apply.
