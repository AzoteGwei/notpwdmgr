#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fill ./assets with the fonts and icons listed in tools/assets.lock.

Every download is checked against its SHA-256. The icons go into one SQLite
file, icons.db, so that the program opens one file instead of thousands:

  icon(pack, name, svg)                                  every picture
  meta(pack, name, title, colour, emoji, words, ord)     what the search looks at
  brand(key, slug, rule), domain(domain, slug)           which logo belongs to an issuer

TwemojiMozilla.ttf gets the emoji that it lacks, see emoji_font.py.

The output is the same bytes every time for the same lock file and the same
SQLite version.

  fetch_assets.py [--out FOLDER] [--write-licence]
"""
import argparse
import hashlib
import json
import pathlib
import re
import sqlite3
import sys
import tarfile
import unicodedata
import urllib.parse
import urllib.request

import emoji_font

ROOT = pathlib.Path(__file__).resolve().parent.parent
LICENCE = ROOT / "licenses" / "SimpleIcons.txt"

# Simple Icons as a project is CC0, but its data file names another licence for
# some logos. These may be redistributed and changed (the program tints them
# and turns them into PNG). Everything else stays out: NC and ND forbid that,
# GPL and AGPL do not belong in this BSD package, and "custom" is a set of
# terms that somebody would have to read again at every update.
FREE = {"CC0-1.0", "Unlicense", "MIT", "BSD-3-Clause", "Apache-2.0", "MPL-2.0", "CC-BY-2.5", "CC-BY-3.0", "CC-BY-4.0",
        "CC-BY-SA-2.0", "CC-BY-SA-2.5", "CC-BY-SA-3.0", "CC-BY-SA-4.0"}

# Brands that are also ordinary words, first names or abbreviations. A folder
# called "Root" is not about the insurance company, so these are suggested only
# for a domain ("grab.com"), never for the bare name.
WORDS = set("""
abstract academia ada agora alchemy alfred ameba analogue answer apostrophe aqua arc archive argo arm asterisk
aspire astral astro atom audible auto backbone backstage bamboo bank bat beats bem bento bentobox bim bit black blender
blueprint bluetooth boat bookmeter boost boots box brave breaker bricks bruno bsd buddy buffer bun bower burton cachet
caddy canonical canvas capacitor castro caterpillar celery cbc ccc cesium chai charles chatbot chef cinnamon circle
civo clerk cobalt cockpit coda coder comma commodore composer conan concourse consul convex cora crayon craftsman
creativecommons crystal css cts cucumber cultura curl cursor cypress daf dart dash dask delphi delta diaspora dior directus
discourse discover doctrine doi dolphin drizzle drone dts dunked dvc eac eagle effect eight elastic electron element
elementary elixir elk elm embark ens ente eraser essentials ethers eve expo express f1 falcon fantom fathom fauna fiat
fig filament files fila fing first fizz flask flat flood flower fluke flutter flux fox framework freelancer fresh frigate
g2a g2g genius ghost gin glance glass gleam glide glitch gnu gemini go grab graphite grav greenhouse grunt gulp gusto
h3 hal handshake harbor haystack headspace hearth helium helix helm helpdesk here hermes hey hibernate hive homepage
homify honey honor hotwire houdini hugo hyper hypothesis iced iceland immer indigo inertia infuse ingress insomnia
intercom ios jasmine jet jordan json jss julia just katana keeper keystone kick kirby kit kitty knowledgebase known
koa koc kuma latex launchpad lazarus leaflet lens less lighthouse lightning line linear lit literal lobsters local
locust longhorn loom loops lua lucia lucid ludwig lumen lydia macos magic mailbox make malt man markdown matrix max maze
mdx medium medusa mermaid messenger meteor metro mg midi mini minds mix mocha modal mongoose monica monster moo mumble
mural nano nebula neon neptune net nfc nim node nomad notes notist note notepad now nuke observable octave opera optimism
orange org origin ory osf otto outline oxygen oyo paddle palette pandas pandora pangolin pantheon passport pelican penny
perforce persistent photon pi picnic pino piped pix plane planet plume poe poetry poly polygon posit presto pretzel
prevention prism progress prometheus proteus protractor pug puma puppet puppeteer purism pwa quarto quasar quest qi
racket radar railway ram rancher rapid ray razor react readme reason recoil red redox refine reflex relay remark remix
render renovate resend rhinoceros rich rider rime ring ripple rive rocket rome rook root roots ros rss rtl rtm ruby ruff
rumble rust rye safari sage sanic sanity sass satellite saturn scala scalar scan scratch seat sentry serverless session
shadow sharp shell shortcut showtime skeleton sketch skip skypack slides smart smoothcomp snapdragon snort snowpack socket
solid solidity sonar spaceship spectrum sphinx spine spinnaker spotlight spring sprint stadia starship stellar stencil
stimulus studio stylus subversion sunrise svg swarm sway swift swiper symphony tails tangled tapas target task teal ted
telegraph temporal tether textual tga things threads tide tidyverse tile timescale tina toll tower transmission trilium
trove tui turbo twenty typer uml umbrella unicode unity upwork v8 valve vapor vault vector vega velocity vespa vim virgin
visa vox vulkan warp wasabi watchtower wayland windsurf wine wire wish workplace xml yarn yew yeti yolo zap zenn zig zod
bob triplet deeplake skipthedishes magenta bistro
""".split())
# Words from the search data that are still, before anything else, a service.
SERVICES = set("""11ty 1password activitypub apple bitcoin git github gitlab javascript mega mysql nba nodejs php siemens
signal sky snowflake sqlite steam stripe tesla wise x zoom zsh""".split())
# One or two characters mean anything unless they are spelled like the brand.
EXACT = {"HP", "LG", "EA", "VK", "QQ", "BT", "O2", "X", "3M"}
MORE_DOMAINS = {"notion.com": "notion"}       # moved since the source link was recorded


def fetch(cache: pathlib.Path, name: str, sha256: str, url: str) -> pathlib.Path:
    path = cache / name
    if not path.exists():
        print("download", name)
        with urllib.request.urlopen(url, timeout=120) as r:
            path.write_bytes(r.read())
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != sha256:
        path.unlink()
        sys.exit(f"{name}: SHA-256 is {got}, expected {sha256}")
    return path


def svgs(archive: pathlib.Path, folder: str) -> dict[str, str]:
    out = {}
    with tarfile.open(archive) as tar:
        for m in tar:
            parts = m.name.split("/", 1)
            if m.isfile() and len(parts) == 2 and parts[1].startswith(folder) and m.name.endswith(".svg"):
                out[pathlib.PurePath(m.name).stem] = tar.extractfile(m).read().decode()
    if not out:
        sys.exit(f"{archive.name}: no icons in {folder}")
    return out


def json_in(archive: pathlib.Path, name: str):
    with tarfile.open(archive) as tar:
        return json.load(tar.extractfile(name))


def words(items) -> str:
    """One keyword per line, with a line break on both sides, so that instr() can tell whole ones."""
    seen = dict.fromkeys(" ".join(i.lower().split()) for i in items)
    return "\n" + "\n".join(w for w in seen if w) + "\n"


# ---- emoji ----

def file_name(emoji: str) -> str:
    """How Twemoji names the file. The same rule is in src/assets.cpp."""
    joined = "\u200d" in emoji
    return "-".join(f"{ord(c):x}" for c in emoji if joined or c != "\ufe0f")


def emoji_meta(files: dict[str, pathlib.Path], icons: dict[str, str]):
    cldr = {}
    for f in ("names-en", "derived-en", "names-zh", "derived-zh", "names-zh-Hant", "derived-zh-Hant"):
        for emoji, v in next(iter(json.loads(files[f"cldr-{f}.json"].read_text()).values()))["annotations"].items():
            # "e10-0" and the like are names of code points, not words.
            cldr.setdefault(emoji.replace("\ufe0f", ""), []).extend(v.get("tts", []) + v.get("default", []))
    order, rows = 0, []
    for line in files["emoji-test.txt"].read_text().splitlines():
        m = re.fullmatch(r"([0-9A-F ]+?)\s*; (?:fully-qualified|component)\s*# \S+ E[\d.]+ (.+)", line)
        if not m:
            continue
        emoji = "".join(chr(int(c, 16)) for c in m[1].split())
        name = next((n for n in (file_name(emoji), file_name(emoji).replace("-fe0f", "")) if n in icons), None)
        if name is None:
            sys.exit(f"Twemoji has no picture for {m[1]} ({m[2]})")
        order += 1
        # The five skin tones of each hand would push everything else off the list.
        tone = len(emoji) > 1 and re.search("[\U0001f3fb-\U0001f3ff]", emoji) is not None
        rows.append((name, m[2], "", emoji, words(cldr.get(emoji.replace("\ufe0f", ""), [])), order + tone * 100000))
    return rows


# ---- Lucide ----

def lucide_meta(tags: dict[str, list[str]], icons: dict[str, str]):
    # Renamed icons are still there under the old name. Keep one, and let the
    # old name find it.
    def picture(svg):
        return re.sub(r'class="[^"]*"', "", svg)
    current = {picture(icons[n]): n for n in sorted(tags) if n in icons}
    old = {}
    for n in sorted(icons):
        if n not in tags:
            old.setdefault(current.get(picture(icons[n]), n), []).append(n)
    names = sorted({n for n in tags if n in icons} | set(old))
    return [(n, n.replace("-", " "), "", "", words(tags.get(n, []) + [o.replace("-", " ") for o in old.get(n, []) if o != n]), i)
            for i, n in enumerate(names)]


# ---- Simple Icons ----

def key(text: str) -> str:
    """What two spellings of a name have in common. The same rule is in src/icon_name.cpp."""
    text = text.lower().replace("+", "plus").replace("&", "and").replace("#", "sharp")
    return "".join(c for c in text if c.isascii() and c.isalnum() or ord(c) >= 0x80)


def plain(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def aliases(icon) -> list[str]:
    a = icon.get("aliases", {})
    return a.get("aka", []) + a.get("old", []) + [d["title"] for d in a.get("dup", [])] + list(a.get("loc", {}).values())


def registrable(host: str) -> str:
    """example.co.uk for www.example.co.uk. The same rule is in src/icon_name.cpp."""
    p = host.lower().strip(".").split(".")
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in ("ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org") else 2
    return ".".join(p[-n:])


def brands(icons):
    """(key, slug, rule) and (domain, slug). Rule 0: suggest; 1: only for a domain; 2: only if spelled the same."""
    by_title, by_alias = {}, {}
    for i in icons:
        for t in {i["title"], plain(i["title"])}:
            by_title.setdefault(key(t), set()).add(i["slug"])
        for t in {f(a) for a in aliases(i) + [i["slug"]] for f in (str, plain)}:
            by_alias.setdefault(key(t), set()).add(i["slug"])
    keys = {k: s for k, s in by_alias.items() if k not in by_title} | by_title
    title = {i["slug"]: i["title"] for i in icons}
    rows = []
    for k, slugs in sorted(keys.items()):
        if len(slugs) != 1 or not k:
            continue
        slug, = slugs
        short = k not in by_title and len(k) <= 3      # abbreviations such as HDB have several owners
        word = k in WORDS or len(k) <= 2 or short
        rows.append((k, slug, 0 if k in SERVICES and k != "x" else 2 if title[slug] in EXACT and k in by_title else int(word)))
    domains = {}
    for i in icons:
        own = {key(t) for t in [i["title"], plain(i["title"]), i["slug"]] + aliases(i)}
        hosts = [urllib.parse.urlsplit(i.get(f, "")).hostname or "" for f in ("source", "guidelines")]
        # "Cars.com" is its own address.
        hosts += [t.lower() for t in [i["title"]] + aliases(i) if re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z]{2,})+", t)]
        for d in {registrable(h) for h in hosts if "." in h}:
            if key(d.split(".")[0]) in own or key(d) in own:
                domains.setdefault(d, set()).add(i["slug"])
    rows_d = {d: next(iter(s)) for d, s in domains.items() if len(s) == 1}
    rows_d |= {d: s for d, s in MORE_DOMAINS.items() if s in title}
    return rows, sorted(rows_d.items())


def licence_list(shipped, left_out) -> str:
    def lines(icons):
        groups = {}
        for i in icons:
            groups.setdefault(i["license"]["type"], []).append(i)
        for name in sorted(groups):
            yield f"\n{name}\n"
            for i in groups[name]:
                yield f"  {i['title']} ({i['slug']}): {i['license'].get('url', i['source'])}\n"
    return ("LOGOS WITH THEIR OWN LICENCE, INCLUDED. The address is where the logo comes from.\n" + "".join(lines(shipped))
            + "\n\nLOGOS LEFT OUT OF THIS PROGRAM because of their licence\n" + "".join(lines(left_out)))


def check_licence(text: str, write: bool) -> None:
    mark = "LOGOS WITH THEIR OWN LICENCE, INCLUDED."
    end = "\n\n----\n"
    before, _, rest = LICENCE.read_text().partition(mark)
    old, _, after = (mark + rest).partition(end)
    if write:
        LICENCE.write_text(before + text.rstrip("\n") + end + after)
    elif old != text.rstrip("\n"):
        sys.exit(f"{LICENCE.name} does not match the locked Simple Icons: run tools/fetch_assets.py --write-licence")


def main() -> None:
    args = argparse.ArgumentParser(description="Download the fonts and icons, and build icons.db")
    args.add_argument("--out", type=pathlib.Path, default=ROOT / "assets", help="folder to fill (default: ./assets)")
    args.add_argument("--write-licence", action="store_true", help="also update the list in licenses/SimpleIcons.txt")
    opt = args.parse_args()
    out = opt.out
    cache = out / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    files = {}
    for line in (ROOT / "tools" / "assets.lock").read_text().splitlines():
        if line and not line.startswith("#"):
            name, sha256, url = line.split()
            files[name] = fetch(cache, name, sha256, url)
            if name.endswith((".ttf", ".ttc")) and name != "TwemojiMozilla.ttf":
                (out / name).write_bytes(files[name].read_bytes())

    def archive(prefix):
        return next(p for n, p in files.items() if n.startswith(prefix))
    simple = json_in(archive("simple-icons-"), "package/data/simple-icons.json")
    left_out = [i for i in simple if "license" in i and i["license"]["type"] not in FREE]
    simple = [i for i in simple if i not in left_out]
    check_licence(licence_list([i for i in simple if "license" in i], left_out), opt.write_licence)

    packs = {
        "twemoji": svgs(archive("twemoji-"), "assets/svg/"),
        "lucide": svgs(archive("lucide-"), "icons/"),
        "simple": svgs(archive("simple-icons-"), "icons/"),
    }
    packs["simple"] = {i["slug"]: packs["simple"][i["slug"]] for i in simple}
    meta = {
        "twemoji": emoji_meta(files, packs["twemoji"]),
        "lucide": lucide_meta(json_in(archive("lucide-"), "package/tags.json"), packs["lucide"]),
        "simple": [(i["slug"], i["title"], "#" + i["hex"].lower(), "", words(aliases(i) + [plain(i["title"])]), n)
                   for n, i in enumerate(simple)],
    }
    brand, domain = brands(simple)

    font, new = emoji_font.complete(files["TwemojiMozilla.ttf"].read_bytes(), archive("fonttools-"),
                                    {emoji: packs["twemoji"][name] for name, _, _, emoji, _, _ in meta["twemoji"]})
    (out / "TwemojiMozilla.ttf").write_bytes(font)
    print("font:", len(new), "emoji added,", sum(len(e) == 1 for e in new), "of them single characters")

    db = out / "icons.db"
    db.unlink(missing_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE icon(pack TEXT, name TEXT, svg TEXT NOT NULL, PRIMARY KEY(pack, name)) WITHOUT ROWID")
    con.execute("CREATE TABLE meta(pack TEXT, name TEXT, title TEXT NOT NULL, colour TEXT NOT NULL, emoji TEXT NOT NULL,"
                " words TEXT NOT NULL, ord INTEGER NOT NULL, PRIMARY KEY(pack, name)) WITHOUT ROWID")
    con.execute("CREATE TABLE brand(key TEXT PRIMARY KEY, slug TEXT NOT NULL, rule INTEGER NOT NULL) WITHOUT ROWID")
    con.execute("CREATE TABLE domain(domain TEXT PRIMARY KEY, slug TEXT NOT NULL) WITHOUT ROWID")
    con.execute("CREATE INDEX domain_slug ON domain(slug)")
    for pack, icons in sorted(packs.items()):
        con.executemany("INSERT INTO icon VALUES(?,?,?)", ((pack, n, s) for n, s in sorted(icons.items())))
        con.executemany("INSERT INTO meta VALUES(?,?,?,?,?,?,?)", ((pack, *m) for m in sorted(meta[pack])))
        print(pack, len(icons), "icons,", len(meta[pack]), "with a name")
    print("simple:", len(left_out), "icons left out because of their licence")
    con.executemany("INSERT INTO brand VALUES(?,?,?)", brand)
    con.executemany("INSERT INTO domain VALUES(?,?)", domain)
    con.commit()
    con.execute("VACUUM")
    con.close()


if __name__ == "__main__":
    main()
