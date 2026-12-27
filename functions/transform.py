"""Restricted C++20 expression lowering for the explicit Centerra build step."""
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from clang.cindex import CursorKind as K, TypeKind

OPS = {"+":1, "-":2, "*":3, "&":5, "|":6, "^":7}


def lower(node, source):
    if (node.kind != K.FUNCTION_DECL or node.semantic_parent.kind != K.TRANSLATION_UNIT
            or node.result_type.kind != TypeKind.UINT or b"#" in source or b"\\" in source):
        raise ValueError("requires standalone macro-free unsigned function")
    args = list(node.get_arguments())
    if len(args) != 1 or args[0].type.kind != TypeKind.UINT:
        raise ValueError("requires one unsigned parameter")
    start, end = node.extent.start.offset, node.extent.end.offset
    snippet = source[start:end].decode("utf-8")
    match = re.fullmatch(r"unsigned\s+[A-Za-z_]\w*\s*\(\s*unsigned\s+([a-zA-Z_]\w*)\s*\)\s*"
                         r"(\{\s*return\s+([a-zA-Z_0-9 ()~+*&|^\t-]{1,512});\s*\})", snippet, re.ASCII)
    if not match or match[1] != args[0].spelling or "\n" in match[2]:
        raise ValueError("unsupported signature or body")
    code = []

    def put(op, a=0, b=0, value=0):
        d = len(code)+1
        if d >= 14:
            raise ValueError("register pressure")
        code.append(struct.pack("<4BI", op,d,a,b,value))
        return d

    def expr(c):
        if c.type.kind != TypeKind.UINT:
            raise ValueError("non-unsigned intermediate")
        children = list(c.get_children())
        if c.kind in (K.PAREN_EXPR, K.UNEXPOSED_EXPR) and len(children)==1:
            return expr(children[0])
        if c.kind == K.DECL_REF_EXPR and c.referenced == args[0]:
            return 0
        if c.kind == K.INTEGER_LITERAL:
            token = next(c.get_tokens()).spelling
            if re.fullmatch(r"(0|[1-9][0-9]{0,9})[uU]",token) and int(token[:-1]) <= 0xffffffff:
                return put(0,value=int(token[:-1]))
        if c.kind == K.UNARY_OPERATOR and next(c.get_tokens()).spelling == "~":
            return put(8,expr(children[0]))
        if c.kind == K.BINARY_OPERATOR and len(children)==2:
            left,right = children
            op = source[left.extent.end.offset:right.extent.start.offset].decode().strip()
            if op in OPS:
                return put(OPS[op],expr(left),expr(right))
        raise ValueError("unsupported expression")

    body = list(node.get_children())[-1]
    statements = list(body.get_children())
    if body.kind!=K.COMPOUND_STMT or len(statements)!=1 or statements[0].kind!=K.RETURN_STMT:
        raise ValueError("requires one return")
    result = expr(next(statements[0].get_children()))
    code.append(struct.pack("<4BI",17,0,result,0,0))
    return (start+match.start(2),end,match[1]), struct.pack("<III",1,1,len(code))+b"".join(code)


def evaluate(rows,units,budget):
    for row in rows.values():
        if row["policy"]=="excluded":
            continue
        if row["path"] not in units:
            row["reason"]="header definition"
            continue
        try:
            span, raw = lower(row["node"],row["path"].read_bytes())
            if (len(raw)-12)//8 > budget:
                raise ValueError("instruction budget")
            row.update(eligible=True,span=span,program=raw,reason="eligible" if row["policy"]!="native" else "native policy")
        except ValueError as error:
            row["reason"]=str(error)


def wrapper(package,pin,name,budget):
    def array(b):
        return ",".join(map(str,b))
    # No local name may shadow the application's parameter.
    var = "centerraProgram" if name!="centerraProgram" else "centerraModule"
    return ("{ static const auto "+var+" = [](){ ::centerra::Trust t; "
            "t.enroll(::centerra::Bytes{"+array(pin)+"}); return ::centerra::vm::Program::open("
            "::centerra::Bytes{"+array(package)+"},t); }(); return "+var+".run("+name+
            ",::centerra::vm::Budget{"+str(budget)+"}); }").encode()


def emit(rows,units,args,budget,report):
    base = args.config.resolve().parent
    dest = args.emit.resolve()
    if dest.exists() or not args.keys or any(dest.is_relative_to(path.parent) for path in units):
        raise ValueError("new output directory and signing keys required")
    if any(x["policy"] in ("required","verified_vm") and not x["eligible"] for x in rows.values()):
        return
    pin = (args.keys/"code.pub").read_bytes()
    if len(pin)!=72:
        raise ValueError("invalid code pin")
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        tmp = Path(scratch)
        output = tmp/"output"
        output.mkdir()
        for path in units:
            source = path.read_bytes()
            replacements = []
            for x in rows.values():
                if x["path"]!=path or not x["eligible"] or x["policy"]=="native":
                    continue
                a,b,name = x["span"]
                raw = tmp/(x["id"]+".raw")
                signed = raw.with_suffix(".cpvm")
                raw.write_bytes(x["program"])
                subprocess.run([args.cli,"code-sign","--input",raw,"--output",signed,"--keys",args.keys],
                               stdout=subprocess.DEVNULL,check=True)
                replacements.append((a,b,wrapper(signed.read_bytes(),pin,name,budget)))
                x.update(protected=True,reason="signed verified wrapper")
            for a,b,body in sorted(replacements,reverse=True):
                source=source[:a]+body+source[b:]
            if replacements:
                source=b'#include <centerra/vm.hpp>\n#line 1\n'+source
            target=output/path.relative_to(base)
            target.parent.mkdir(exist_ok=True,parents=True)
            target.write_bytes(source)
        (output/"coverage.json").write_text(json.dumps(report(rows),indent=2),encoding="utf-8")
        output.rename(dest)
