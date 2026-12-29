#!/usr/bin/env python3
"""Check that the exported API covers the public API of the crates it exposes.

    api-coverage.py <api-coverage.txt> <src dir> <crate>.json ...

The .json files are rustdoc's (`cargo rustdoc -p <crate> -- -Z
unstable-options --output-format json`).  The public API of a crate is every
function, constant, static, type alias, trait, struct and enum a user of the
crate can name, every public inherent method and associated constant of
those structs and enums, and every method and associated constant of those
traits; an item that is re-exported is listed once, at its shortest path,
and an item of another crate that is re-exported is listed at the path it
is re-exported at.  Trait implementations and struct fields are not listed:
their type stands for them.  Neither are enum variants: the bindings match
the error enums of channels_sv2 without a wildcard arm (but for the one the
crate marks non_exhaustive), so a new variant of one does not compile until
it has a variant here.
A type in a private module that no path names is not seen, and neither is a
public macro, an associated type of a trait or what a glob re-export of
another crate brings in.

Each line of api-coverage.txt is one of

    <item> = <name>[, <name>...]        the item is reached through these
    <pattern> = ! <n> <reason>          the <n> items the pattern matches
                                        (`*` is any run of characters) are
                                        left out of the exported API, and why

A name is an exported type (`Sv2Encoder`), a method of an exported object
(`Sv2Encoder::encode`) or an exported function (`sv2_seen_shares_budget`),
as the sources under the src dir export them with `uniffi`.

Only a line that leaves items out is a pattern, and it says how many items
it matches, so that a new item of a crate is never taken in unseen; any
other line names one item, letter for letter.  The
check fails when an item has no line or more than one, when a name is not
exported, when a line matches no item, and when a pattern matches
another number of items than it says.  With `--list` it prints the items and
does not check.
"""
import fnmatch
import json
import os
import re
import sys


def kind(item):
    return next(iter(item["inner"]))


def walk(doc, module_id, path, out, seen):
    index = doc["index"]
    for child in index[str(module_id)]["inner"]["module"]["items"]:
        item = index.get(str(child))
        if item is None or item["visibility"] != "public":
            continue
        k = kind(item)
        if k == "use":
            use = item["inner"]["use"]
            target = index.get(str(use["id"])) if use["id"] is not None else None
            if target is None:
                # a re-export of another crate's item
                if not use["is_glob"]:
                    out.setdefault((f"{path}::{use['name']}", None), []).append(f"{path}::{use['name']}")
                continue
            if use["is_glob"]:
                if kind(target) == "module" and (use["id"], path) not in seen:
                    seen.add((use["id"], path))
                    walk(doc, use["id"], path, out, seen)
                continue
            item, k, name = target, kind(target), use["name"]
        else:
            name = item["name"]
        here = f"{path}::{name}"
        if k == "module":
            if (item["id"], here) not in seen:
                seen.add((item["id"], here))
                walk(doc, item["id"], here, out, seen)
        elif k in ("function", "constant", "static", "type_alias"):
            out.setdefault((item["id"], None), []).append(here)
        elif k == "trait":
            out.setdefault((item["id"], None), []).append(here)
            for member_id in item["inner"]["trait"]["items"]:
                member = index[str(member_id)]
                if kind(member) in ("function", "assoc_const"):
                    out.setdefault((item["id"], member["name"]), []).append(f"{here}::{member['name']}")
        elif k in ("struct", "enum", "union"):
            out.setdefault((item["id"], None), []).append(here)
            for impl_id in item["inner"][k]["impls"]:
                impl = index[str(impl_id)]["inner"]["impl"]
                if impl["trait"] is not None:
                    continue
                for member_id in impl["items"]:
                    member = index[str(member_id)]
                    if member["visibility"] == "public" and kind(member) in ("function", "assoc_const"):
                        out.setdefault((item["id"], member["name"]), []).append(f"{here}::{member['name']}")


def public_api(files):
    items = set()
    for file in files:
        doc = json.load(open(file))
        out = {}
        walk(doc, doc["root"], doc["index"][str(doc["root"])]["name"], out, set())
        # a re-exported item once, at its shortest path
        items.update(min(paths, key=lambda p: (p.count("::"), p)) for paths in out.values())
    return sorted(items)


def exported_names(src):
    """The types, methods and functions the sources export with `uniffi`."""
    names = set()
    for root, _, files in os.walk(src):
        for file in files:
            if not file.endswith(".rs"):
                continue
            lines = open(os.path.join(root, file)).read().split("\n")
            exported_impl = None
            for number, line in enumerate(lines):
                # the attribute lines right above the item
                first = number
                while first > 0 and lines[first - 1].lstrip().startswith(("#[", "///")):
                    first -= 1
                above = "".join(lines[first:number])
                declared = re.match(r"pub (?:struct|enum) (\w+)", line)
                if declared and "uniffi::" in above:
                    names.add(declared.group(1))
                opened = re.match(r"impl (\w+) \{", line)
                if opened:
                    exported_impl = opened.group(1) if "#[uniffi::export]" in above else None
                if line == "}":
                    exported_impl = None
                function = re.match(r"(\s*)pub fn (\w+)", line)
                if function and exported_impl and function.group(1) == "    ":
                    names.add(f"{exported_impl}::{function.group(2)}")
                if function and not function.group(1) and "#[uniffi::export]" in above:
                    names.add(function.group(2))
    return names


def main():
    args = sys.argv[1:]
    listing = "--list" in args
    args = [a for a in args if a != "--list"]
    if listing:
        print("\n".join(public_api(args)))
        return 0
    coverage, files = args[0], args[2:]
    items = public_api(files)
    exported = exported_names(args[1])
    lines, failures = {}, []
    for number, line in enumerate(open(coverage), 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        where = f"api-coverage.txt:{number}"
        pattern, _, value = (part.strip() for part in line.partition("="))
        leaves_out = value.startswith("!")
        # a line that leaves items out is a pattern; any other names one item
        matched = [i for i in items if (fnmatch.fnmatchcase(i, pattern) if leaves_out else i == pattern)]
        if not matched:
            failures.append(f"{where}: `{pattern}` matches nothing in the crates")
        if leaves_out:
            count, _, reason = value[1:].strip().partition(" ")
            if not count.isdigit() or not reason.strip():
                failures.append(f"{where}: `{pattern}` is left out without `! <n> <reason>`")
            elif int(count) != len(matched):
                failures.append(f"{where}: `{pattern}` matches {len(matched)} items, not {count}: " + ", ".join(matched))
        else:
            for name in (n.strip() for n in value.split(",")):
                if name not in exported:
                    failures.append(f"{where}: `{name}` is not exported")
        for item in matched:
            lines.setdefault(item, []).append(str(number))
    failures += [f"not covered: {i}" for i in items if i not in lines]
    failures += [f"{i} has more than one line: {', '.join(n)}" for i, n in lines.items() if len(n) > 1]
    print("\n".join(failures))
    print(f"{len(items)} public items, {len(lines)} covered", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
