"""Bundle an already tested local build. Never use this unsigned archive for production."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
out = Path(sys.argv[1]).absolute()
if out.exists():
    raise FileExistsError(out)
build = root/"out/vs2022"
with tempfile.TemporaryDirectory(dir=out.parent) as temp:
    stage = Path(temp)/"sdk"
    subprocess.run(["ctest","--test-dir",build,"-C","Release","--output-on-failure","--no-tests=error"],check=True)
    subprocess.run(["cmake","--install",build,"--prefix",stage,"--config","Release"],check=True)
    def files():
        return sorted(p for p in stage.rglob("*") if p.is_file())
    inventory = {}
    for p in files():
        if p.suffix.lower() in {".pdb",".pfx",".dpapi",".cpkey",".pem"}:
            raise ValueError("private material in package")
        inventory[p.relative_to(stage).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    info = json.loads(subprocess.check_output([stage/"bin/centerra.exe","doctor","--json"]))
    report = dict(build=info,channel="development",signed=False,sha256=inventory,
                  components=[dict(name="nlohmann/json",version="3.12.0",license="MIT"),
                              dict(name="libclang",version="18.1.1",scope="build tool only")])
    (stage/"inventory.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    archive=Path(temp)/"sdk.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for p in files():
            entry=zipfile.ZipInfo(p.relative_to(stage).as_posix())
            z.writestr(entry,p.read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(archive) as z:
        if z.testzip() or len(z.namelist())!=len(inventory)+1:
            raise ValueError("archive verification failed")
    archive.rename(out)
