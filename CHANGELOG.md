# Changelog

## 1.0.0-beta (2026-12-31)

First public version.

- Scan all drivers and compare them with LOLDrivers and the Microsoft blocklist
- Static analysis with Ghidra: IOCTL codes, expected field values, missing length checks
- Coverage-guided fuzzing in a disposable VM, without source code or Intel PT
- Crashes are repeated on the unmodified driver, reduced and cross-checked
- Vendor reports in English and German
- Check of installed programs and services
- Optional download of missing tools on first start, verified by checksum
- Unattended setup of the test VM
