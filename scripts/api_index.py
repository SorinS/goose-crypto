#!/usr/bin/env python3
"""Write the "API index" at the end of a library's README: every public
name, by module, between the markers <!-- api-index --> and
<!-- /api-index -->. Run it after changing a library's API:

    python3 scripts/api_index.py bignum     # or asn1, x509, tls, ssh

A name is public when its declaration is in the library's namespace; the
namespace LIB_detail holds the internals and is left out.
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
BEGIN, END = "<!-- api-index -->", "<!-- /api-index -->"
QUAL = r'(?:deprecated(?:\s+"[^"]*")?\s+)?(?:(?:export(?:\s+"[^"]*")?|extern|checkfree|simd|inline|recursive|coro)\s+)*'
DECL = re.compile(r"^" + QUAL + r"(fn|thread_fn|struct|enum|let|var)\s+((?:[A-Za-z_]\w*::)?)([A-Za-z_]\w*)")


def sources(lib):
    files = [os.path.join(ROOT, lib + ".goose")] + sorted(glob.glob(os.path.join(ROOT, lib, "*.goose")))
    for f in files:
        if os.path.exists(f) and re.search(r"^namespace\s+" + lib + r"\s*;", open(f).read(), re.M):
            yield f


def main():
    lib = sys.argv[1]
    lines = [BEGIN, "", "## API index", "",
             f"Every public name of `{lib}`, by module: what this README describes and 1.0",
             "keeps. (Generated from the sources by `scripts/api_index.py`.)", ""]
    total = 0
    for f in sources(lib):
        mod = os.path.relpath(f, ROOT)[:-len(".goose")].replace(os.sep, ".")
        kinds = {"types": [], "constants": [], "fns": []}
        seen = set()
        for line in open(f):
            m = DECL.match(line)
            if not m or m.group(2) or m.group(3) in seen:
                continue
            seen.add(m.group(3))
            k = m.group(1)
            kinds["types" if k in ("struct", "enum") else "constants" if k in ("let", "var") else "fns"].append(m.group(3))
        parts = []
        if kinds["types"]:
            parts.append("types " + " ".join(f"`{n}`" for n in kinds["types"]))
        if kinds["constants"]:
            parts.append("constants " + " ".join(f"`{n}`" for n in kinds["constants"]))
        if kinds["fns"]:
            parts.append(" ".join(f"`{n}`" for n in kinds["fns"]))
        if parts:
            lines.append(f"- **`crypto.{mod}`**: " + "; ".join(parts))
            total += sum(len(v) for v in kinds.values())
    lines += ["", END]
    path = os.path.join(ROOT, lib, "README.md")
    text = open(path).read()
    block = "\n".join(lines) + "\n"
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END) + 1:]
    else:
        text = text.rstrip("\n") + "\n\n" + block
    open(path, "w").write(text)
    print(f"{lib}: {total} public names")


if __name__ == "__main__":
    main()
