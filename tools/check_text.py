#!/usr/bin/env python3
"""What tools/po.sh check looks at beyond the tools of gettext:
  - no Chinese, Japanese or Korean in src/: sentences there are English, and
    po/ translates them. A line that holds such words as data says /*data*/
  - tr() and trn() get literals, because xgettext finds nothing else
  - a translation keeps the placeholders, the shortcut after a tab, the file
    patterns after a bar, and the line breaks at both ends
Usage: check_text.py SOURCE_FOLDER FILE.po..."""
import ast
import pathlib
import re
import sys

LETTER = re.compile("[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff\U00020000-\U0003ffff]")
CALL = re.compile(r"\btrn?\(\s*(?!\s*(?:\"|const char \*))")
PLACE = re.compile(r"%(?:(\d+)\$)?([-+ #0]*\d*(?:\.\d+)?)(hh|h|ll|l|z|j|t|L)?([a-zA-Z%])")
bad = []


def entries(path):
    """The msgid, msgid_plural and msgstr of a .po file, as (line, dict)."""
    entry, key, start = {}, None, 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines() + [""], 1):
        if m := re.match(r'(msgctxt|msgid_plural|msgid|msgstr(?:\[\d+\])?) (".*")$', line):
            key = m[1]
            if key in entry and key == "msgid":      # no empty line between two of them
                yield start, entry
                entry = {}
            if key == "msgid":
                start = number
            entry[key] = ast.literal_eval(m[2])
        elif line.startswith('"') and key:
            entry[key] += ast.literal_eval(line)
        elif not line.strip():
            if "msgid" in entry:
                yield start, entry
            entry, key = {}, None


def places(text):
    """Position -> type of value: what wxString::Format will take from its arguments."""
    found, following = {}, 0
    for m in PLACE.finditer(text):
        if m[4] == "%":
            continue
        following += 1
        found[int(m[1] or following)] = (m[3] or "") + m[4]
    return found


def compare(where, source, text):
    if places(source) != places(text):
        bad.append(f"{where}: other placeholders than in the original: {text!r}")
    if source.partition("\t")[2] != text.partition("\t")[2]:
        bad.append(f"{where}: another shortcut than in the original: {text!r}")
    if source.split("|")[1::2] != text.split("|")[1::2]:
        bad.append(f"{where}: other file patterns than in the original: {text!r}")
    for end in str.startswith, str.endswith:
        if end(source, "\n") != end(text, "\n"):
            bad.append(f"{where}: begins or ends with a line break where the original does not, or the reverse")


for file in sorted(pathlib.Path(sys.argv[1]).rglob("*.[ch]pp")):
    for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
        if LETTER.search(line) and "/*data*/" not in line:
            bad.append(f"{file}:{number}: write English here, and put the translation into po/: {line.strip()}")
        if CALL.search(line.partition("//")[0]):
            bad.append(f"{file}:{number}: tr() needs a literal, or nobody can translate it: {line.strip()}")

for name in map(pathlib.Path, sys.argv[2:]):
    for number, entry in entries(name):
        if not entry["msgid"]:
            continue
        for key, text in entry.items():
            if key.startswith("msgstr") and text:
                singular = "msgid_plural" not in entry
                compare(f"{name}:{number}", entry["msgid" if singular else "msgid_plural"], text)

print("\n".join(bad), end="\n" if bad else "")
sys.exit(1 if bad else 0)
