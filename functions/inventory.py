"""Explicit build-time frontend for integrated, trusted source trees."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "out/tools"))
from clang import cindex as ci

K = ci.CursorKind
KINDS = {K.FUNCTION_DECL, K.CXX_METHOD, K.CONSTRUCTOR, K.DESTRUCTOR,
         K.CONVERSION_FUNCTION, K.FUNCTION_TEMPLATE, K.LAMBDA_EXPR}


def walk(node):
    if node.location.is_in_system_header:
        return
    if node.kind in KINDS and (node.kind == K.LAMBDA_EXPR or node.is_definition()):
        yield node
    for child in node.get_children():
        yield from walk(child)


def classify(path, owned, excluded):
    top = path.parts[0].lower()
    if top in ("tests", "test"):
        return "test"
    if top in ("third_party", "vendor"):
        return "third_party"
    if top in ("generated", "build", "out"):
        return "generated"
    if top in excluded or top not in owned:
        return "outside_scope"
    return "application"


def collect(config, cli):
    subprocess.run([cli, "audit", "--config", config, "--json"], check=True, stdout=subprocess.DEVNULL)
    data = json.loads(config.read_text(encoding="utf-8-sig"))
    policy = data["functionProtection"]
    base = config.parent
    owned = {s[:-3].lower() for s in policy["include"]}
    excluded = {s[:-3].lower() for s in policy["exclude"]}
    rows = {}
    units = {}
    index = ci.Index.create()
    for top in sorted(owned):
        source = base / top
        if not source.is_dir() or source.resolve().parent != base:
            raise ValueError("missing or redirected source root")
        for path in sorted(source.rglob("*")):
            if path.suffix.lower() not in (".cpp", ".cc", ".cxx"):
                continue
            if path.resolve()!=path or not path.resolve().is_relative_to(source):
                raise ValueError("redirected translation unit")
            unit = index.parse(str(path), args=["-std=c++20", "-x", "c++", "-I" + str(base)])
            for diag in unit.diagnostics:
                if diag.severity >= ci.Diagnostic.Error:
                    raise ValueError(str(diag))
            units[path] = unit
            for node in walk(unit.cursor):
                if not node.location.file:
                    continue
                src = Path(node.location.file.name).resolve()
                if not src.is_relative_to(base):
                    continue
                rel = src.relative_to(base)
                owner = classify(rel, owned, excluded)
                usr = node.get_usr() or f"lambda@{node.location.offset}"
                identity = hashlib.sha256((rel.as_posix() + "\n" + usr).encode()).hexdigest()
                override = policy["overrides"].get(identity, {})
                selected = override.get("policy", policy["defaultPolicy"])
                if owner != "application":
                    if selected in ("required", "verified_vm") and override:
                        raise ValueError("required function outside application scope")
                    selected = "excluded"
                if identity in rows and (rows[identity]["path"]!=src or rows[identity]["node"].extent.start.offset!=node.extent.start.offset):
                    raise ValueError("ambiguous function identity")
                rows[identity] = dict(id=identity, name=node.displayname or "<lambda>",
                    source=rel.as_posix(), line=node.location.line, kind=node.kind.name,
                    ownership=owner, policy=selected, eligible=False, protected=False,
                    reason=override.get("reason", owner if selected == "excluded" else "native"),
                    node=node, path=src)
    if not units or policy["overrides"].keys() - rows.keys():
        raise ValueError("no translation units or unmatched function overrides")
    return rows, units, data


def report(rows):
    items = [{k:v for k,v in row.items() if k not in ("node", "path", "program", "span")}
             for row in rows.values()]
    total = len(items)
    eligible = sum(x["eligible"] for x in items)
    protected = sum(x["protected"] for x in items)
    excluded = sum(x["policy"] == "excluded" for x in items)
    failed = [x["id"] for x in items if x["policy"] in ("required", "verified_vm") and not x["protected"]]
    return dict(total=total, eligible=eligible, protected=protected, excluded=excluded,
                unsupported=total-excluded-eligible, native=total-excluded-protected, failed=failed,
                eligibleCoverage=protected/eligible if eligible else None,
                totalCoverage=protected/total if total else None, functions=items)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--emit",type=Path)
    parser.add_argument("--keys",type=Path)
    args = parser.parse_args()
    rows, units, data = collect(args.config.resolve(), args.cli.resolve())
    from transform import evaluate, emit
    evaluate(rows,units,data.get("budget",10000))
    if args.emit:
        if data["preset"] not in ("light","medium"):
            raise ValueError("development source generation only")
        emit(rows,units,args,data.get("budget",10000),report)
    result = report(rows)
    print(json.dumps(result, indent=2))
    return 5 if result["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
