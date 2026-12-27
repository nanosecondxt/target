"""Only temporary copies, throwaway detached keys and a nonexistent certificate ID."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

cli = Path(sys.argv[1]).resolve()

def invoke(action, file, *args, expected=0):
    proc = subprocess.run([cli,"exe",action,"--input",file,*args,"--json"],
                          capture_output=True, timeout=30)
    assert proc.returncode == expected, (proc.returncode,proc.stdout,proc.stderr)
    result = json.loads(proc.stdout)
    assert result["ok"] == (expected==0)
    return result


with TemporaryDirectory() as temp:
    directory=Path(temp)
    app=directory/"测试 App.ExE"
    original=cli.read_bytes()
    app.write_bytes(original)
    keys=directory/"trusted"
    pin="0"*40
    receipt=Path(str(app)+".cpxsig")
    invoke("verify",app,expected=6)
    invoke("sign",app,"--cert","bad",expected=2)
    invoke("sign",app,"--cert",pin,"--output",app,expected=4)
    invoke("sign",app,"--cert",pin,expected=6)
    assert not (directory/"测试 App.signed.exe").exists()
    assert list(directory.iterdir()) == [app]
    result=invoke("seal",app,"--keys",keys)
    assert receipt.is_file() and Path(result["signature"])==receipt
    assert not result["embedded"] and app.read_bytes()==original
    assert result["keyId"]==invoke("check",app,"--keys",keys)["keyId"]
    invoke("seal",app,"--keys",keys,expected=4)
    old=receipt.read_bytes()
    app.write_bytes(original+b"changed")
    invoke("check",app,"--keys",keys,expected=6)
    app.write_bytes(original)
    second=directory/"other.exe"
    second.write_bytes(original)
    other=directory/"other-keys"
    invoke("seal",second,"--keys",other)
    invoke("check",app,"--keys",other,expected=6)
    Path(str(second)+".cpxsig").write_bytes(old)
    invoke("check",second,"--keys",keys,expected=6)
    receipt.write_bytes(old[:-1]+bytes([old[-1]^1]))
    invoke("check",app,"--keys",keys,expected=6)
    for data in (b"",b"MZ",b"MZ"+b"\xff"*80,original[:128]):
        app.write_bytes(data)
        invoke("verify",app,expected=7)
    invoke("seal",keys/"exe.pub","--keys",keys,expected=2)
    invoke("seal",second,"--preset","maximum",expected=2)
