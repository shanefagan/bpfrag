#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""LICENSE-THIRD-PARTY: the licences of the code that is linked into bpfrag.

    packaging/third-party.py            write it (`just third-party`)
    packaging/third-party.py --check    fail if it isn't what it should be (CI)

The file is committed, so the packages install it like any other and don't
need Python or the crates' sources to build. It names the crates without their
versions: it only changes when a crate comes, goes or changes its licence, and
not with every update.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "LICENSE-THIRD-PARTY"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")

HEAD = """\
bpfrag is under the MIT licence, see LICENSE. Its program also holds the code
of these libraries, each under the licence whose text follows. Where there is a
choice, it is MIT, or BSD-2-Clause where MIT isn't offered.

Made by packaging/third-party.py from what the libraries bring along.
"""

# Which text applies where a crate can be had under several licences: the first
# of these that it offers, and how to recognise it.
CHOICES = {
    "MIT": "permission is hereby granted, free of charge",
    "BSD-2-Clause": "redistributions in binary form must reproduce",
}

# C code inside a crate, with a licence of its own.
INSIDE = {
    "libbpf-sys": (
        "libbpf (LGPL-2.1-only OR BSD-2-Clause), https://github.com/libbpf/libbpf",
        "libbpf/LICENSE.BSD-2-Clause",
    ),
}

RUST = (
    "Rust's standard library (MIT OR Apache-2.0), https://github.com/rust-lang/rust",
    """\
Copyright The Rust Project Developers (see https://thanks.rust-lang.org)
Parts of it have other authors and licences. COPYRIGHT-library.html, which comes
with each release of Rust, names them all.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.""",
)


def linked(target):
    """The crates in the program: not those that only build it, test it or write code for it."""
    argv = ["cargo", "metadata", "--format-version=1", "--locked", f"--filter-platform={target}"]
    cargo = subprocess.run(argv, cwd=ROOT, check=False, stdout=subprocess.PIPE)
    if cargo.returncode:
        sys.exit("cargo metadata failed")
    data = json.loads(cargo.stdout)
    packages = {p["id"]: p for p in data["packages"]}
    needs = {n["id"]: n["deps"] for n in data["resolve"]["nodes"]}
    root = data["resolve"]["root"]
    seen, todo = {root}, [root]
    while todo:
        for dep in needs[todo.pop()]:
            macros = any("proc-macro" in t["kind"] for t in packages[dep["pkg"]]["targets"])
            if dep["pkg"] in seen or macros or all(k["kind"] for k in dep["dep_kinds"]):
                continue
            seen.add(dep["pkg"])
            todo.append(dep["pkg"])
    return [packages[i] for i in seen - {root}]


def flat(text):
    return " ".join(text.split())


def texts(package):
    """The licence that applies, from the files in the crate, and notices that go with it."""
    here = Path(package["manifest_path"]).parent
    files = {f for f in here.iterdir() if re.match(r"(un)?licen[cs]e|copying|copyright|notice", f.name, re.IGNORECASE)}
    if package["license_file"]:
        files.add(here / package["license_file"])
    read = {f.name: f.read_text(errors="replace").strip() for f in sorted(files) if f.is_file()}
    offers = re.split(r"\s+OR\s+|/", package["license"] or "")
    if " AND " not in (package["license"] or ""):
        for choice, words in CHOICES.items():
            fits = [n for n, t in read.items() if words in flat(t).lower()]
            if choice in offers and fits:
                return [t for n, t in read.items() if n in fits or n.lower().startswith("notice")]
    if not read:
        sys.exit(f"{package['name']} ({package['license']}) has no text of its licence: look it up, and add it here")
    return list(read.values())


def page():
    under = {}

    def add(name, text):
        under.setdefault(flat(text), (text, set()))[1].add(name)

    for package in {p["id"]: p for target in TARGETS for p in linked(target)}.values():
        name = package["name"]
        for text in texts(package):
            add(f"{name} ({package['license']}), https://crates.io/crates/{name}", text)
        if name in INSIDE:
            inside, file = INSIDE[name]
            text = (Path(package["manifest_path"]).parent / file).read_text()
            add(inside, text.partition("License-Text:")[2].strip() or text.strip())
    add(*RUST)
    out = [HEAD]
    for text, names in sorted(under.values(), key=lambda u: min(u[1]).lower()):
        out.append("=" * 80 + "\n" + "\n".join(sorted(names, key=str.lower)) + "\n\n" + text + "\n")
    return "\n".join(out)


def main():
    new = page()
    if sys.argv[1:] == ["--check"]:
        if not FILE.exists() or FILE.read_text() != new:
            sys.exit(f"{FILE.name} isn't up to date: run 'just third-party' and commit it")
        print(f"{FILE.name} is up to date")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        FILE.write_text(new)


if __name__ == "__main__":
    main()
