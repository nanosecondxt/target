import subprocess, sys, tempfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
cli,dest = Path(sys.argv[1]),Path(sys.argv[2])
with tempfile.TemporaryDirectory(dir=dest.parent) as td:
    keys = Path(td)/"keys"
    subprocess.run([cli,"keygen","--keys",keys],check=True)
    subprocess.run([sys.executable,root/"functions/inventory.py","--cli",cli,
                    "--config",root/"examples/project.json","--keys",keys,"--emit",Path(td)/"stage"],check=True,stdout=subprocess.DEVNULL)
    import json
    stage = Path(td)/"stage"
    summary=json.loads((stage/"coverage.json").read_bytes())
    if summary["protected"]!=3 or summary["total"]!=11:
        raise RuntimeError("unexpected coverage")
    for file in ("src/arithmetic.cpp","src/second.cpp","coverage.json"):
        (dest/file).parent.mkdir(exist_ok=True,parents=True)
        (stage/file).replace(dest/file)
