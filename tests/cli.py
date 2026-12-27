import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

exe = Path(sys.argv[1]).resolve()


def run(*args, code=0):
    proc = subprocess.run([exe,*args,"--json"],capture_output=True)
    assert proc.returncode == code,(args, proc.returncode, proc.stdout, proc.stderr)
    data = json.loads(proc.stdout)
    assert data["ok"] == (code==0)
    return data


with TemporaryDirectory() as td:
    root = Path(td)/"工程 test"
    root.mkdir()
    keys = root/"identity"
    cfg = root/"project.json"
    out = root/"dist"
    assets = root/"assets"
    assets.mkdir()
    (assets/"welcome.txt").write_bytes(b"text"*500)
    project = dict(schema=1,project="Example",preset="light",build="test",mode="development",
                   release=1,resources="assets",output="dist")
    def write(**changes):
        cfg.write_text(json.dumps(project|changes))
    write()
    run("doctor")
    run("keygen","--keys",keys)
    run("keygen","--keys",keys,code=4)
    run("protect","--config",cfg,"--dry-run","--preset","maximum")
    run("protect","--config",cfg,"--keys",keys,"--preset","maximum",code=5)
    run("audit","--config",cfg,"--config",cfg,code=2)
    for change, status in [(dict(mode="production"),5),(dict(output="../escape"),3),
                           (dict(resources="assets:alt"),4),(dict(output="assets/nested"),4),
                           (dict(security={"failClosed":False}),5),(dict(unknown=True),3)]:
        write(**change)
        run("audit","--config",cfg,code=status)
    write(preset="high")
    run("audit","--config",cfg,"--preset","light",code=5)
    assert not out.exists()
    write()
    run("protect","--config",cfg,"--keys",keys)
    run("protect","--config",cfg,"--keys",keys,code=4)
    run("vault","verify","--input",out/"assets.cpvault","--keys",keys)
    run("manifest","verify","--input",out/"release.cpm","--keys",keys,"--product","Example","--floor","1")
    (out/"assets.cpvault").write_bytes(b"changed")
    run("manifest","verify","--input",out/"release.cpm","--keys",keys,"--product","Example","--floor","1",code=6)
    common=["--product","Example","--keys",keys]
    lic=root/"example.cplic"
    run("license","issue",*common,"--feature","pro","--expires","4000000000","--id","dev","--output",lic)
    run("license","verify",*common,"--feature","pro","--input",lic)
    run("license","verify",*common,"--feature","other","--input",lic,code=5)
    patch=root/"test.cpupdate"
    run("update","pack",*common,"--input",cfg,"--output",patch,"--version","2","--floor","1")
    run("update","verify",*common,"--input",patch,"--floor","1")
    dest=root/"install"
    dest.mkdir()
    run("update","install",*common,"--input",patch,"--root",dest,"--floor","1")
    run("update","install",*common,"--input",patch,"--root",dest,"--floor","1",code=5)
