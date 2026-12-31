/* Runs in the test VM only: loads the driver, sends generated requests and logs through COM1. */
#include <windows.h>
#include <psapi.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <stdint.h>
#include <cpuid.h>

static HANDLE com = INVALID_HANDLE_VALUE;
static char dir[MAX_PATH], names_before[1 << 20], names_after[1 << 20];
static DWORD codes[512]; static int ncodes;
static uint64_t seed = 1, start_i, count_n = 1000;
static int report_mode; static uint64_t mod_base, mod_size;

static void say(const char *f, ...) {
    char b[1024]; va_list a; DWORD w; va_start(a, f);
    int n = vsnprintf(b, sizeof b - 1, f, a); va_end(a);
    if (n < 0) return;
    if (n > (int)sizeof b - 2) n = sizeof b - 2;
    b[n++] = '\n';
    if (com != INVALID_HANDLE_VALUE) { WriteFile(com, b, n, &w, 0); FlushFileBuffers(com); } else fwrite(b, 1, n, stdout);
}

static int in_test_vm(void) {
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    if (!(c >> 31)) return 0;
    HKEY k; char v[128] = ""; DWORD n = sizeof v - 1;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &k)) return 0;
    RegQueryValueExA(k, "SystemProductName", 0, 0, (BYTE *)v, &n); RegCloseKey(k);
    return !strcmp(v, "HolySysTestVM");
}

static uint64_t rng(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static DWORD sizes[64], nums[64], combo[1024][3]; static int nsizes, nnums, ncombo, grid, prepare, waiting, israw;
static __thread DWORD ptrmode; static DWORD idx[4096]; static int nidx, chain, nthreads;
static DWORD wait_s, rawptr, rawhdr[3]; static BYTE rawdata[4096];

/* Learning: requests that reached new driver code. The host writes to fed on a hit. */
static struct { uint64_t i; DWORD code, nin, nout; BYTE d[4096]; } keep[512]; static int nkeep, nknown, learn, live, usecov; static DWORD news[512]; static int nnews;
static struct { DWORD at, w; uint64_t v; } field[256]; static int nfield;   /* values the driver expects at fixed positions */
static volatile LONG fed;
static HANDLE covdev = INVALID_HANDLE_VALUE; static int quicklog;
/* Reports the number of a request before it is sent. After a crash it is the last one in the log. */
static void mark_request(uint64_t i) {
    DWORD got;
    if (quicklog && nthreads < 2 && !nidx && DeviceIoControl(covdev, CTL_CODE(0x22, 0x9A1, METHOD_NEITHER, FILE_ANY_ACCESS), 0, (DWORD)i, 0, 0, &got, 0)) return;
    say("R %llu", i);
}
/* Fast coverage: probe bytes of the driver copy. New hits are reported and their request is kept. */
static BYTE *marks, known_marks[8192]; static uint64_t nmarks;
static int fresh(uint64_t i) {
    static char t[900]; int n = 0, any = 0;
    if (!marks) return 0;
    for (uint64_t k = 0; k < nmarks; k += 8) {
        if (*(volatile uint64_t *)(marks + k) == *(uint64_t *)(known_marks + k)) continue;
        for (int j = 0; j < 8 && k + j < nmarks; j++) if (marks[k + j] && !known_marks[k + j]) {
            known_marks[k + j] = 1; any = 1; n += snprintf(t + n, sizeof t - n, ",%llu", k + j);
            if (n > 850) { say("COV %llu %s", i, t + 1); n = 0; }
        }
    }
    if (n) say("COV %llu %s", i, t + 1);
    return any;
}
static void keep_it(uint64_t i, DWORD code, BYTE *in, DWORD nin, DWORD nout) {
    if (nkeep == 512) return;
    keep[nkeep].i = i; keep[nkeep].code = code; keep[nkeep].nin = nin; keep[nkeep].nout = nout; memcpy(keep[nkeep++].d, in, nin);
}

/* Sets a field to the value the driver compares it with, sometimes just next to it. */
static void put_field(uint64_t *s, BYTE *in, DWORD nin) {
    int k = rng(s) % nfield; uint64_t v = field[k].v; if (rng(s) % 4 == 0) v += rng(s) % 2 ? 1 : -1;
    if (field[k].at + field[k].w <= nin) memcpy(in + field[k].at, &v, field[k].w);
}

/* Request i depends only on the job and on i, so it can be repeated exactly. */
static void make(uint64_t i, DWORD *code, BYTE *in, DWORD *nin, DWORD *nout) {
    static const uint64_t odd[] = {0, 1, 0xff, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ull,
        0x7fffffffffffffffull, 0xffffffffffffffffull, 0x4141414141414141ull, 0x10000, 0xfffff80000000000ull};
    uint64_t s = seed ^ (i * 0xD6E8FEB86659FD93ull);
    ptrmode = israw ? rawptr : 0;
    if (israw) { *code = rawhdr[0]; *nin = rawhdr[1]; *nout = rawhdr[2]; memcpy(in, rawdata, rawhdr[1]); return; }
    if (grid) {   /* probing: every code with every size, once with zeros, once with ones */
        uint64_t k = i; int ones = k % 2; k /= 2;
        *nout = sizes[k % nsizes]; k /= nsizes; *nin = sizes[k % nsizes]; k /= nsizes; *code = codes[k % ncodes];
        memset(in, 0, *nin); if (ones) for (DWORD p = 0; p + 4 <= *nin; p += 4) in[p] = 1;
        return;
    }
    if (learn && i < (uint64_t)nknown) { *code = keep[i].code; *nin = keep[i].nin; *nout = keep[i].nout; memcpy(in, keep[i].d, *nin); return; }
    int known = 0; while (known < nkeep && keep[known].i < i) known++;
    if (learn && known && rng(&s) % 10 < 9) {   /* variant of a request that has already reached new code */
        int e = rng(&s) % 2 && known > 4 ? known - 1 - rng(&s) % 4 : rng(&s) % known;
        *code = keep[e].code; *nin = keep[e].nin; *nout = keep[e].nout; memcpy(in, keep[e].d, *nin);
        for (int k = 1 + (rng(&s) % 4 == 0) * (rng(&s) % 3); k--;) {
            DWORD how = rng(&s) % 8, span = *nin > 64 && rng(&s) % 4 ? 64 : *nin;
            if (how == 0) { DWORD n = sizes[rng(&s) % nsizes]; if (n > *nin) memset(in + *nin, 0, n - *nin); *nin = n; continue; }
            if (!span) continue;
            DWORD at = rng(&s) % span, w = 1u << rng(&s) % 4;
            if (nfield && rng(&s) % 3 == 0) { put_field(&s, in, *nin); continue; }
            if (how < 4) in[at] = (BYTE)rng(&s);
            else if (how < 7) {
                uint64_t v = nnums ? nums[rng(&s) % nnums] - (rng(&s) % 4 == 0) : odd[rng(&s) % 12];
                if (rng(&s) % 2) at -= at % w;
                if (at + w <= *nin) memcpy(in + at, &v, w);
            } else in[at] += rng(&s) % 2 ? 1 : -1;
        }
        return;
    }
    if (chain) {   /* sequences: each group of 64 requests mixes only two to four kinds, so that they affect each other */
        uint64_t g = seed ^ ((i / 64) * 0xA0761D6478BD642Full); int kinds = 2 + rng(&g) % 3, pick = rng(&s) % kinds;
        for (int k = 0; k < pick; k++) rng(&g);
        uint64_t x = rng(&g);
        if (ncombo && x % 4) { DWORD *c = combo[(x >> 8) % ncombo]; *code = c[0]; *nin = c[1]; *nout = c[2]; }
        else { *code = codes[(x >> 8) % ncodes]; *nin = sizes[(x >> 20) % nsizes]; *nout = sizes[(x >> 32) % nsizes]; }
    } else if (ncombo && rng(&s) % 10 < 8) { DWORD *c = combo[rng(&s) % ncombo]; *code = c[0]; *nin = c[1]; *nout = c[2]; }
    else { *code = codes[rng(&s) % ncodes]; *nin = sizes[rng(&s) % nsizes]; *nout = sizes[rng(&s) % nsizes]; }
    int style = rng(&s) % 4;
    for (DWORD p = 0; p < *nin; p++) in[p] = style ? 0 : (BYTE)rng(&s);
    if (style) for (int k = 1 + rng(&s) % 4; k--;) if (*nin >= 4) {
        DWORD w = *nin >= 8 && rng(&s) % 2 ? 8 : 4, span = rng(&s) % 2 && *nin > 32 ? 32 : *nin, at = (rng(&s) % (span / w)) * w;
        uint64_t v = nnums && rng(&s) % 2 ? nums[rng(&s) % nnums] - 1 + rng(&s) % 3 : odd[rng(&s) % 12];
        memcpy(in + at, &v, w);
    }
    if (nfield && rng(&s) % 4) for (int k = 1 + rng(&s) % 4; k--;) put_field(&s, in, *nin);
}

static int reopens(uint64_t i) { return chain && nthreads < 2 && (seed ^ i) * 0xE7037ED1A0B428DBull >> 59 == 0; }

static int list(char *t, DWORD *out, int max) {
    int n = 0; for (t = strtok(t, ","); t && n < max; t = strtok(0, ",")) out[n++] = strtoul(t, 0, 0); return n;
}

static void read_job(const char *p) {
    static char line[65536];
    FILE *f = fopen(p, "r"); if (!f) return;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0; char *v = strchr(line, '='); if (!v) continue; *v++ = 0;
        if (!strcmp(line, "seed")) seed = _strtoui64(v, 0, 0);
        else if (!strcmp(line, "start")) start_i = _strtoui64(v, 0, 0);
        else if (!strcmp(line, "count")) count_n = _strtoui64(v, 0, 0);
        else if (!strcmp(line, "base")) mod_base = _strtoui64(v, 0, 0);
        else if (!strcmp(line, "size")) mod_size = _strtoui64(v, 0, 0);
        else if (!strcmp(line, "chain")) chain = 1;
        else if (!strcmp(line, "learn")) learn = 1;
        else if (!strcmp(line, "live")) live = 1;
        else if (!strcmp(line, "marks")) usecov = 1;
        else if (!strcmp(line, "news")) nnews = list(v, news, 512);
        else if (!strcmp(line, "threads")) { nthreads = strtoul(v, 0, 0); if (nthreads > 8) nthreads = 8; }
        else if (!strcmp(line, "field") && nfield < 256) {   /* position,width,value */
            char *e; field[nfield].at = strtoul(v, &e, 0); field[nfield].w = *e ? strtoul(e + 1, &e, 0) : 0; field[nfield].v = *e ? _strtoui64(e + 1, 0, 0) : 0;
            DWORD w = field[nfield].w; if (field[nfield].at < 4096 && (w == 1 || w == 2 || w == 4 || w == 8)) nfield++;
        }
        else if (!strcmp(line, "known")) {   /* from earlier runs: code,in,out,hex data */
            static BYTE b[4096]; DWORD x[3]; char *h = strrchr(v, ','); if (!h) continue; *h++ = 0;
            if (list(v, x, 3) != 3 || x[1] > 4096 || x[2] > 4096) continue;
            memset(b, 0, sizeof b); for (DWORD k = 0; k < x[1] && h[0] && h[1]; k++, h += 2) { char y[3] = {h[0], h[1], 0}; b[k] = (BYTE)strtoul(y, 0, 16); }
            keep_it(0, x[0], b, x[1], x[2]); nknown = nkeep;
        }
        else if (!strcmp(line, "idx")) nidx = list(v, idx, 4096);
        else if (!strcmp(line, "ptr")) rawptr = strtoul(v, 0, 0);
        else if (!strcmp(line, "wait")) wait_s = strtoul(v, 0, 0);
        else if (!strcmp(line, "grid")) grid = 1;
        else if (!strcmp(line, "raw")) {   /* exactly this request: code,in,out,hex data */
            char *h = strrchr(v, ','); if (!h) continue; *h++ = 0;
            if (list(v, rawhdr, 3) != 3 || rawhdr[1] > 4096 || rawhdr[2] > 4096) continue;
            for (DWORD k = 0; k < rawhdr[1] && h[0] && h[1]; k++, h += 2) { char x[3] = {h[0], h[1], 0}; rawdata[k] = (BYTE)strtoul(x, 0, 16); }
            israw = 1; codes[0] = rawhdr[0]; ncodes = nsizes = 1;
        }
        else if (!strcmp(line, "mode")) { report_mode = !strcmp(v, "report"); prepare = !strcmp(v, "prepare"); waiting = !strcmp(v, "wait"); }
        else if (!strcmp(line, "codes")) ncodes = list(v, codes, 512);
        else if (!strcmp(line, "sizes")) nsizes = list(v, sizes, 64);
        else if (!strcmp(line, "nums")) nnums = list(v, nums, 64);
        else if (!strcmp(line, "combo") && ncombo < 1024) { DWORD c[3]; if (list(v, c, 3) == 3 && c[1] <= 4096 && c[2] <= 4096) memcpy(combo[ncombo++], c, sizeof c); }
    }
    fclose(f);
    for (int i = 0; i < nsizes; i++) if (sizes[i] > 4096) sizes[i] = 4096;
    /* what was learned is restored exactly from the numbers */
    static BYTE in[4096]; DWORD c, a, b; for (int k = 0; k < nnews; k++) { make(news[k], &c, in, &a, &b); keep_it(news[k], c, in, a, b); }
}

static void privilege(const char *n) {
    HANDLE t; TOKEN_PRIVILEGES p = {1}; 
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueA(0, n, &p.Privileges[0].Luid)) AdjustTokenPrivileges(t, 0, &p, 0, 0, 0);
    CloseHandle(t);
}

/* Restricted token: checks whether a normal user may open the device too. */
static HANDLE user_token(void) {
    HANDLE t, r = 0, imp = 0; BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof sid;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t)) return 0;
    if (CreateRestrictedToken(t, LUA_TOKEN, 0, 0, 0, 0, 0, 0, &r)) {
        CreateWellKnownSid(WinMediumLabelSid, 0, sid, &n);
        TOKEN_MANDATORY_LABEL l = {{sid, SE_GROUP_INTEGRITY}};
        if (SetTokenInformation(r, TokenIntegrityLevel, &l, sizeof l + n))
            DuplicateTokenEx(r, TOKEN_ALL_ACCESS, 0, SecurityImpersonation, TokenImpersonation, &imp);
        CloseHandle(r);
    }
    CloseHandle(t); return imp;
}

static HANDLE open_dev(const char *n) {
    char p[600]; snprintf(p, sizeof p, "\\\\.\\%s", n);
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, 0);
    return h != INVALID_HANDLE_VALUE ? h : CreateFileA(p, 0, 3, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, 0);
}

static void send_dump(void) {
    WIN32_FIND_DATAA f, best = {0}; HANDLE h = FindFirstFileA("C:\\Windows\\Minidump\\*.dmp", &f); char p[MAX_PATH];
    if (h == INVALID_HANDLE_VALUE) { say("NODUMP"); return; }
    do if (CompareFileTime(&f.ftLastWriteTime, &best.ftLastWriteTime) > 0) best = f; while (FindNextFileA(h, &f));
    FindClose(h); snprintf(p, sizeof p, "C:\\Windows\\Minidump\\%s", best.cFileName);
    FILE *d = fopen(p, "rb"); uint64_t x[5] = {0}; uint32_t code = 0;
    if (!d) { say("NODUMP"); return; }
    fseek(d, 0x38, SEEK_SET); fread(&code, 4, 1, d); fseek(d, 0x40, SEEK_SET); fread(x, 8, 4, d);
    say("BUGCHECK 0x%x 0x%llx 0x%llx 0x%llx 0x%llx", code, x[0], x[1], x[2], x[3]);
    /* call stack in the minidump: addresses that point into the tested driver */
    uint32_t st[2] = {0}; uint64_t v; fseek(d, 0x2028, SEEK_SET); fread(st, 4, 2, d);
    if (mod_base && st[0] && st[1] <= 0x40000 && !fseek(d, st[0], SEEK_SET))
        for (uint32_t i = 0, hit = 0; i < st[1] / 8 && hit < 4 && fread(&v, 8, 1, d) == 1; i++)
            if (v >= mod_base + 0x1000 && v < mod_base + mod_size) { say("STACK +0x%llx", v - mod_base); hit++; }
    fclose(d);
}

static const uint64_t badptr[] = {0, 0x20, 0xFFFF900000000010ull};
static void pick_ptr(uint64_t i, DWORD code) {
    if (!israw && (code & 3) == 3) { uint64_t x = (seed ^ i) * 0x9E3779B97F4A7C15ull >> 60; ptrmode = x < 2 ? 1 : x < 5 ? 2 : 0; }
}

/* Looks for kernel addresses in the answer. An echo of the input does not count. */
static LPVOID kmods[2048]; static DWORD nkmods; static int leaks; static struct { DWORD code, off; int n; } spots[256]; static int nspots;
static void leak(uint64_t i, DWORD code, BYTE *out, DWORD got, BYTE *in, DWORD nin) {
    for (DWORD o = 0; o + 8 <= got && leaks < 400; o += 4) {
        uint64_t v; memcpy(&v, out + o, 8);
        if (v < 0xFFFF800000000000ull || v >= 0xFFFFFF0000000000ull || !(uint32_t)v || (uint32_t)v == 0xFFFFFFFF) continue;
        int echo = 0; for (DWORD k = 0; k + 8 <= nin && !echo; k++) echo = !memcmp(in + k, &v, 8);
        if (echo) continue;
        int sp = 0; while (sp < nspots && (spots[sp].code != code || spots[sp].off != o)) sp++;
        if (sp == nspots) { if (nspots == 256) return; spots[nspots].code = code; spots[nspots++].off = o; }
        if (spots[sp].n++ >= 3) continue;   /* three reports per spot are enough */
        int mod = 0; for (DWORD k = 0; k < nkmods && !mod; k++) mod = kmods[k] && v >= (uint64_t)kmods[k] && v < (uint64_t)kmods[k] + 0x40000;
        say("LEAK %llu %lu %lu %s 0x%llx", i, code, o, mod ? "modul" : "speicher", v); leaks++; o += 4;
    }
}

/* Loads the helper driver and maps the coverage bytes of the driver copy. */
static void load_cov(SC_HANDLE m) {
    char p[MAX_PATH]; snprintf(p, sizeof p, "%sholycov.sys", dir);
    if (!CopyFileA(p, "C:\\Windows\\Temp\\holycov.sys", 0)) { say("NOCOV copy %lu", GetLastError()); return; }
    SC_HANDLE s = CreateServiceA(m, "holycov", 0, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, "C:\\Windows\\Temp\\holycov.sys", 0, 0, 0, 0, 0);
    if (!s || !StartServiceA(s, 0, 0)) { say("NOCOV load %lu", GetLastError()); return; }
    covdev = CreateFileA("\\\\.\\HolyCov", GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    if (covdev == INVALID_HANDLE_VALUE) say("NOCOV open %lu", GetLastError());
    else { DWORD got; quicklog = DeviceIoControl(covdev, CTL_CODE(0x22, 0x9A1, METHOD_NEITHER, FILE_ANY_ACCESS), 0, 0xffffffff, 0, 0, &got, 0); }
}
static void map_marks(uint64_t base) {
    uint64_t x[2] = {base, 0}; DWORD got = 0;
    if (covdev == INVALID_HANDLE_VALUE) return;
    if (!DeviceIoControl(covdev, CTL_CODE(0x22, 0x9A0, METHOD_BUFFERED, FILE_ANY_ACCESS), x, 8, x, 16, &got, 0) || x[1] <= 16) { say("NOCOV map %lu", GetLastError()); return; }
    marks = (BYTE *)x[0] + 16; nmarks = *(uint64_t *)((BYTE *)x[0] + 8); if (nmarks > sizeof known_marks - 8) nmarks = sizeof known_marks - 8;
    say("MARKS %llu", nmarks);
}

/* Sends the requests. Several workers at once expose bugs that only appear when requests overlap. */
static HANDLE dev[16], tok_g; static char devname[16][256]; static int devuser[16], nd, nworkers; static volatile LONG okc, hung;
static DWORD WINAPI worker(LPVOID arg) {
    uint64_t me = (intptr_t)arg, total = nidx ? nidx : count_n; DWORD code, nin, nout;
    BYTE *in = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_READWRITE), *out = VirtualAlloc(0, 65536, MEM_COMMIT, PAGE_READWRITE);
    OVERLAPPED ov = {0}; ov.hEvent = CreateEventA(0, 1, 0, 0);
    for (uint64_t n = me; n < total && !hung; n += nworkers) {
        uint64_t i = nidx ? idx[n] : start_i + n;
        make(i, &code, in, &nin, &nout); pick_ptr(i, code);
        if (nworkers == 1 || (me == 0 && n % 64 == 0)) mark_request(i);
        int k = i % nd;
        if (reopens(i)) {   /* drop the connection in the middle of a sequence and open it again */
            HANDLE old = dev[k], h2 = INVALID_HANDLE_VALUE; CloseHandle(old);
            if (devuser[k] && tok_g && SetThreadToken(0, tok_g)) { h2 = open_dev(devname[k]); RevertToSelf(); }
            if (h2 == INVALID_HANDLE_VALUE) h2 = open_dev(devname[k]);
            dev[k] = h2;
        }
        /* METHOD_NEITHER passes pointers through unchecked: a good driver has to reject bad pointers */
        BYTE *pin = ptrmode ? (BYTE *)badptr[ptrmode] : in;
        memset(out, 0, nout); ResetEvent(ov.hEvent); DWORD got = 0; HANDLE h = dev[k];
        BOOL r = DeviceIoControl(h, code, pin, nin, out, nout, &got, &ov);
        if (!r && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, 500)) CancelIoEx(h, &ov);
            if (WaitForSingleObject(ov.hEvent, 5000)) { hung = 1; say("HANG %llu", i); return 0; }
            r = GetOverlappedResult(h, &ov, &got, 0);
        }
        if (live && ((nworkers == 1 && fresh(i)) || fed)) { fed = 0; if (i >= (uint64_t)nknown) { if (nkeep < 512) say("NEW %llu", i); keep_it(i, code, in, nin, nout); } }
        if (r) InterlockedIncrement(&okc);
        if (r && got <= nout) leak(i, code, out, got, in, nin);
        if (grid && r) say("OK %lu,%lu,%lu", code, nin, nout);
    }
    return 0;
}

/* Opens all devices that were added since the driver was loaded. */
static void find_devices(HANDLE tok) {
    Sleep(1000); QueryDosDeviceA(0, names_after, sizeof names_after);
    for (char *a = names_after; *a && nd < 16; a += strlen(a) + 1) {
        char *b = names_before; while (*b && strcmp(a, b)) b += strlen(b) + 1;
        if (*b || strstr(a, "USBSTOR") || strstr(a, "WPDBUSENUM") || !strncmp(a, "UMDFCtrlDev", 11)) continue;
        HANDLE h = INVALID_HANDLE_VALUE; const char *who = "user";
        if (tok && SetThreadToken(0, tok)) { h = open_dev(a); RevertToSelf(); }
        if (h == INVALID_HANDLE_VALUE) { h = open_dev(a); who = h == INVALID_HANDLE_VALUE ? "none" : "admin"; }
        say("DEVICE %s %s", who, a);
        if (h != INVALID_HANDLE_VALUE) { snprintf(devname[nd], sizeof devname[nd], "%s", a); devuser[nd] = *who == 'u'; dev[nd++] = h; }
    }
}

/* Registers a made-up device and assigns the driver to it. There is no real hardware behind it. */
static int fake_device(void) {
    static const GUID cls = {0x4d36e97d, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};   /* class System */
    SP_DEVINFO_DATA d = {sizeof d}; DWORD flags = 0; ULONG state = 0, problem = 0;
    HDEVINFO set = SetupDiCreateDeviceInfoList(&cls, 0); if (set == INVALID_HANDLE_VALUE) return 0;
    static const char id[] = "ROOT\\HOLYSYS\0"; const char *step = "create"; say("PNP");
    BOOL ok = SetupDiCreateDeviceInfoA(set, "HOLYSYS", &cls, "Holy.sys", 0, DICD_GENERATE_ID, &d);
    if (ok) { step = "register"; ok = SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_HARDWAREID, (BYTE *)id, sizeof id)
        && SetupDiRegisterDeviceInfo(set, &d, 0, 0, 0, 0)
        && SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_SERVICE, (BYTE *)"holytarget", 11)
        && SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_CONFIGFLAGS, (BYTE *)&flags, 4); }
    if (!ok) { say("PNPFAIL %s %lu", step, GetLastError()); return 0; }
    CONFIGRET e = CM_Setup_DevNode(d.DevInst, CM_SETUP_DEVNODE_READY);
    for (int n = 0; n < 20; n++) {
        if (CM_Get_DevNode_Status(&state, &problem, d.DevInst, 0) == CR_SUCCESS && (state & DN_STARTED)) { say("PNPSTART"); return 1; }
        Sleep(500);
    }
    say("PNPFAIL start %lu status 0x%lx problem %lu", (DWORD)e, state, problem); return 0;
}

int main(int argc, char **argv) {
    static BYTE in[4096]; DWORD code, nin, nout;
    GetModuleFileNameA(0, dir, sizeof dir); *(strrchr(dir, '\\') + 1) = 0;
    if (argc == 4 && !strcmp(argv[1], "--show")) {   /* only prints a request, sends nothing */
        read_job(argv[2]); if (!ncodes || !nsizes) return 2;
        make(_strtoui64(argv[3], 0, 0), &code, in, &nin, &nout); pick_ptr(_strtoui64(argv[3], 0, 0), code);
        printf("0x%lx %lu %lu ", code, nin, nout); for (DWORD i = 0; i < nin; i++) printf("%02x", in[i]);
        printf("%s %lu %d\n", nin ? "" : "-", ptrmode, reopens(_strtoui64(argv[3], 0, 0))); return 0;
    }
    if (!in_test_vm()) { fputs("Stopped: this program runs in the Holy.sys test VM only.\n", stderr); return 3; }
    com = CreateFileA("\\\\.\\COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    char job[MAX_PATH]; snprintf(job, sizeof job, "%sjob.txt", dir); say("HELLO"); read_job(job);
    if (waiting) {   /* standby VM: waits for the second USB stick and starts its job */
        say("WAITING");
        for (;;) {
            for (char c = 'D'; c <= 'Z'; c++) {
                char x[32]; if (c == dir[0]) continue;
                snprintf(x, sizeof x, "%c:\\job.txt", c); if (GetFileAttributesA(x) == INVALID_FILE_ATTRIBUTES) continue;
                snprintf(x, sizeof x, "%c:\\agent.exe", c); if (GetFileAttributesA(x) == INVALID_FILE_ATTRIBUTES) continue;
                STARTUPINFOA si = {sizeof si}; PROCESS_INFORMATION pi; CloseHandle(com);
                if (CreateProcessA(x, 0, 0, 0, 0, 0, 0, 0, &si, &pi)) { WaitForSingleObject(pi.hProcess, INFINITE); return 0; }
                /* a freshly plugged stick is sometimes not quite ready: retry for up to 20 seconds */
                DWORD why = GetLastError(); static int tries;
                com = CreateFileA("\\\\.\\COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
                if (++tries < 40) { Sleep(500); continue; }
                say("ERROR start %lu", why); goto off;
            }
            Sleep(200);
        }
    }
    if (prepare) {   /* Driver Verifier: exposes silent memory errors in the tested driver */
        HKEY k; DWORD lvl = 0x93B; static const char mm[] = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
        LONG e = RegOpenKeyExA(HKEY_LOCAL_MACHINE, mm, 0, KEY_SET_VALUE, &k);
        if (!e) e = RegSetValueExA(k, "VerifyDrivers", 0, REG_SZ, (BYTE *)"holytarget.sys", 15);
        if (!e) e = RegSetValueExA(k, "VerifyDriverLevel", 0, REG_DWORD, (BYTE *)&lvl, 4);
        /* Watch the input buffer too: Windows allocates it with the tag IoSB, the verifier alone does not see it */
        DWORD tag = 'I' | 'o' << 8 | 'S' << 16 | 'B' << 24, over = 1;
        if (!e) e = RegSetValueExA(k, "PoolTag", 0, REG_DWORD, (BYTE *)&tag, 4);
        if (!e) e = RegSetValueExA(k, "PoolTagOverruns", 0, REG_DWORD, (BYTE *)&over, 4);
        if (!e) e = RegFlushKey(k);
        say(e ? "ERROR verifier %ld" : "PREPARED", e); goto off;
    }
    if (report_mode) { send_dump(); say("DONE"); goto off; }
    if (!ncodes || !nsizes) { say("ERROR no request codes"); goto off; }
    privilege("SeDebugPrivilege");
    SC_HANDLE m = OpenSCManagerA(0, 0, SC_MANAGER_ALL_ACCESS);
    if (usecov) load_cov(m);
    char src[MAX_PATH]; snprintf(src, sizeof src, "%sdriver.sys", dir);
    if (!CopyFileA(src, "C:\\Windows\\Temp\\holytarget.sys", 0)) { say("ERROR copy %lu", GetLastError()); goto off; }
    /* continue only when no devices have been added for 2 seconds (USB stick, at most 30 s) */
    QueryDosDeviceA(0, names_before, sizeof names_before);
    for (int calm = 0, n = 0; calm < 4 && n < 60; n++) {
        Sleep(500); DWORD len = QueryDosDeviceA(0, names_after, sizeof names_after);
        calm = len && !memcmp(names_before, names_after, len) ? calm + 1 : 0; memcpy(names_before, names_after, sizeof names_after);
    }
    SC_HANDLE s = CreateServiceA(m, "holytarget", 0, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, "C:\\Windows\\Temp\\holytarget.sys", 0, 0, 0, 0, 0);
    if (!s) { say("ERROR service %lu", GetLastError()); goto off; }
    say("LOADING");
    if (!StartServiceA(s, 0, 0)) { say("NOLOAD %lu", GetLastError()); goto off; }
    LPVOID mods[2048]; DWORD need = 0; char bn[128];
    if (EnumDeviceDrivers(mods, sizeof mods, &need)) for (DWORD i = 0; i < need / sizeof *mods && i < 2048; i++)
        if (GetDeviceDriverBaseNameA(mods[i], bn, sizeof bn) && !_stricmp(bn, "holytarget.sys")) { say("BASE 0x%llx", (uint64_t)mods[i]); if (usecov) map_marks((uint64_t)mods[i]); }
    nkmods = need / sizeof *mods < 2048 ? need / sizeof *mods : 2048; memcpy(kmods, mods, nkmods * sizeof *mods);
    HANDLE tok = user_token();
    find_devices(tok);
    if (!nd && fake_device()) find_devices(tok);   /* PnP drivers create their device only when Windows assigns one to them */
    if (!nd) { say("NODEVICE"); goto off; }
    if (live && !usecov) { fed = 0; say("FEED 0x%llx", (uint64_t)&fed); }
    if (wait_s) { say("WAIT"); Sleep(wait_s * 1000); }
    nworkers = nthreads > 1 ? nthreads : 1; tok_g = tok;
    HANDLE th[8]; for (int k = 0; k < nworkers; k++) th[k] = CreateThread(0, 0, worker, (LPVOID)(intptr_t)k, 0, 0);
    WaitForMultipleObjects(nworkers, th, TRUE, INFINITE); if (hung) goto off;
    Sleep(2000); say("ACCEPTED %ld", okc); say("DONE");
off:
    system("shutdown /s /f /t 0"); return 0;
}
