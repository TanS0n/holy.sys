![Holy.sys](images/banner.svg)

**Finds vulnerable Windows drivers and tests them in a disposable VM. A few clicks instead of five tools.**

![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-blue) ![Languages](https://img.shields.io/badge/Python%20%7C%20C%20%7C%20Java-informational) [![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE) ![Status](https://img.shields.io/badge/Status-hobby%20project-orange)

![Result of a full check](images/result.png)

*The picture shows a self-written practice driver with a bug planted on purpose.*

## What does it do?

Drivers run with the highest privileges, so attackers like to bring along signed drivers with holes in them (BYOVD). Holy.sys covers the whole path:

1. **Scan:** read every driver on the PC and compare it with LOLDrivers and the Microsoft blocklist
2. **Read the code:** Ghidra looks for IOCTL codes, expected values and missing length checks
3. **Fuzz:** the driver runs in a test VM without network, guided by coverage
4. **Confirm:** repeat the crash in fresh VMs, shrink the trigger, run control tests
5. **Report:** a ready-made vendor report in English or German

It also checks installed programs for known vulnerabilities and services for unsafe permissions.

> [!IMPORTANT]
> On your own Windows, Holy.sys only reads. Drivers are started in the VM and nowhere else. Findings stay on your PC, nothing is sent.

![Scanner](images/scanner.png)

## Requirements

| | Scan only | Full check |
|---|---|---|
| Windows 10 or 11, 64-bit | yes | yes |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) 12 or newer | | yes |
| [JDK 25](https://adoptium.net) | | yes |
| [QEMU for Windows](https://www.qemu.org/download/#windows) | | yes |
| Windows 11 IoT Enterprise LTSC evaluation (ISO) | | yes |
| Windows Hypervisor Platform, SVM or VT-x enabled in the BIOS | | yes |
| Free disk space | | 45 GB |
| Memory | | 16 GB recommended |

Ghidra, Java and QEMU can be downloaded by Holy.sys itself. It checks your PC first and only offers what is missing.

## Getting started

1. Download `HolySys.exe` from **Releases** and start it
2. Click **Scan PC**

Once, for the full check:

1. On first start, confirm the download of missing tools. You see source and size before anything is loaded, and every file is verified against the provider's checksum
2. Download the Windows evaluation ISO from Microsoft and leave it in your Downloads folder. The setup window links to the page
3. In the menu, open the advanced section, then **Tools**, and use the setup to build the test VM. Windows installs itself in there without a single click

Then pick a driver and click **Full check**.

<details>
<summary><b>Command line</b></summary>

```text
holy scan                      scan this PC
holy check driver.sys          rate a single driver
holy full  driver.sys          full check with the test VM
holy report driver.sys         draft report, add --de for German
holy compare old.sys new.sys   compare two versions
holy programs                  check installed programs
holy setup --download          get missing tools, asks first
holy setup --iso windows.iso   build the test VM
holy update --cve              download lists and the vulnerability database
```

</details>

## How it works

```mermaid
flowchart LR
    A[Driver] --> B[Ghidra<br>codes, fields, hints]
    B --> C[Copy with<br>coverage probes]
    B --> D[Fuzzer in the VM]
    C --> D
    D -->|new code reached| E[(Corpus)]
    E --> D
    D -->|crash| F[Replay on<br>the original]
    F --> G[Report]
```

- **Coverage without source code or Intel PT.** A copy of the driver gets small probes. Every crash must reproduce on the unmodified original
- **Keeps learning.** Requests that reach new code are stored per driver
- **Watched input buffer.** Driver Verifier and special pool expose even small out-of-bounds reads
- **Reproducible.** Every request depends only on seed and index

## How good is it?

| Measurement | Result |
|---|---|
| Practice drivers, buggy and fixed versions | 26 of 26 classified correctly |
| Bug behind four nested checks | 0 of 3 runs without learning, 3 of 3 with it |
| Speed on a real driver | about 10,000 requests per second, coverage included |

Measured on a Ryzen AI 7 350. The practice drivers are small and self-written, so this does not tell you how many bugs are found in real drivers.

## Limits

- "Nothing found" does not mean "safe"
- Drivers that need a real chip often cannot be tested
- WDF drivers are analysed, but testing them in the VM is unproven so far
- 64-bit drivers only
- Tested on a single AMD PC so far. Intel should work, feedback is welcome
- The tool downloader was tested with small stand-in files, not yet with the full downloads or the QEMU installation
- Not a replacement for kAFL or syzkaller
- The source strings of the user interface are German, the English texts live in `lang/en.json`

## FAQ

**Why does Windows show a warning at startup?** The file has no paid certificate. If you want to be sure, build it from source.

**Does it send data anywhere?** No. It downloads public lists and, if you agree, the missing tools. All matching happens on your PC.

**Does it build exploits?** No, and it will stay that way.

**I found something. Now what?** Tell the vendor first. Holy.sys suggests a contact. Please do not post unfixed vulnerabilities in the issues.

## Building it yourself

```powershell
python -m venv venv
venv\Scripts\pip install -r requirements.txt
venv\Scripts\python holysys\gui.py    # start from source
powershell -ExecutionPolicy Bypass -File build.ps1    # build both .exe files
```

The VM parts (`agent.c`, `holycov.c`) are compiled with MinGW-w64, the `.exe` is built with PyInstaller.

## Responsible use

Only for your own devices and drivers you are allowed to test. Use at your own risk.

Idea and direction are mine, a large part of the code was written with AI assistance.

## Credits

[LOLDrivers](https://github.com/magicsword-io/LOLDrivers) (Apache-2.0), [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [QEMU](https://www.qemu.org), [pefile](https://github.com/erocarrera/pefile), [PySide6](https://doc.qt.io/qtforpython-6/)

## License

[MIT](LICENSE). Third-party parts are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
