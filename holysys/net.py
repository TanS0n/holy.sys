"""The only place with internet access. Fixed addresses, downloads only, no information about the PC or findings."""
import re, urllib.request

ALLOWED = [r"https://www\.loldrivers\.io/api/drivers\.json", r"https://aka\.ms/VulnerableDriverBlockList",
           r"https://www\.cisa\.gov/sites/default/files/feeds/known_exploited_vulnerabilities\.json",
           r"https://nvd\.nist\.gov/feeds/json/cve/2\.0/nvdcve-2\.0-(?:\d{4}|modified)\.json\.gz",
           r"https://github\.com/CVEProject/cvelistV5/releases/download/cve_(\d{4}-\d\d-\d\d)_(at_end_of_day|\d{4}Z)/\1_delta_CVEs_at_(?:end_of_day|\d{4}Z)\.zip",
           # tools, only after the user has agreed (fetch.py)
           r"https://api\.github\.com/repos/NationalSecurityAgency/ghidra/releases/latest",
           r"https://github\.com/NationalSecurityAgency/ghidra/releases/download/[\w.]+/ghidra_[\d.]+_PUBLIC_\d+\.zip",
           r"https://api\.adoptium\.net/v3/assets/latest/25/hotspot\?architecture=x64&image_type=jdk&os=windows",
           r"https://github\.com/adoptium/temurin25-binaries/releases/download/[\w.%+-]+/OpenJDK25U-jdk_x64_windows_hotspot_[\w.]+\.zip",
           r"https://qemu\.weilnetz\.de/w64/(?:qemu-w64-setup-\d{8}\.(?:exe|sha512))?"]


def download(url, timeout=120):
    """Opens an allowed address for reading. Everything else is refused."""
    if not any(re.fullmatch(a, url) for a in ALLOWED):
        raise RuntimeError("Diese Internetadresse ist in Holy.sys nicht erlaubt.")
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=timeout)
