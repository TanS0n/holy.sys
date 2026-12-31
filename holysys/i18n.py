"""Translation. Source strings are German, the placeholder {} stands for any value."""
import json, re
import paths

LANGS = {"de": "Deutsch", "en": "English"}
lang = "de"
_tables = {}


def system():
    try:
        import ctypes
        return "de" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 7 else "en"
    except (AttributeError, OSError):
        return "de"


def table(code):
    if code not in _tables:
        with open(paths.base("lang", code + ".json"), encoding="utf-8") as f:
            d = json.load(f)
        rules = []
        for k, v in sorted(((k, v) for k, v in d.items()), key=lambda x: -len(x[0])):
            pat = re.escape(k).replace(r"\{\}", "(.*?)" if not k.endswith("{}") else "(.*?)")
            if k.endswith("{}"):
                pat = pat[:-5] + "(.*)"
            pat = (r"(?<!\w)" if k[0].isalnum() else "") + pat + (r"(?!\w)" if k[-1].isalnum() else "")
            rules.append((re.compile(pat), v))
        _tables[code] = (d, rules)
    return _tables[code]


def translate(text, code):
    if code == "de" or not text:
        return text
    exact, rules = table(code)
    if text in exact:
        return exact[text]
    out = []
    for line in text.split("\n"):
        kept = []  # text that is already translated is protected

        def put(m, v):
            parts = iter(m.groups())
            for piece in re.split(r"(\{\})", v):
                if piece == "{}":
                    yield next(parts, "")
                elif piece:
                    kept.append(piece)
                    yield f"\x00{len(kept) - 1}\x01"
        for rx, v in rules:
            line = rx.sub(lambda m: "".join(put(m, v)), line)
        while "\x00" in line:
            line = re.sub("\x00(\\d+)\x01", lambda m: kept[int(m[1])], line)
        out.append(line)
    return "\n".join(out)


def t(text):
    return translate(text, lang)
