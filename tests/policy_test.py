import json
from pathlib import Path
import subprocess
import sys
import tempfile

base=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)
    (root/"src").mkdir()
    (root/"assets").mkdir()
    (root/"src/main.cpp").write_text("unsigned a(unsigned n) { return n+1u; }\nint b(int n) { return n; }")
    config=json.loads((base/"examples/project.json").read_bytes())
    path=root/"plan.json"
    command=[sys.executable,base/"functions/inventory.py","--cli",sys.argv[1],"--config",path]
    def scan(expected):
        path.write_text(json.dumps(config))
        p=subprocess.run(command,capture_output=True)
        assert p.returncode==expected, p.stderr
        return json.loads(p.stdout)
    rows=scan(0)["functions"]
    config["functionProtection"]["overrides"]={rows[1]["id"]:dict(policy="required",reason="critical")}
    assert scan(5)["failed"]==[rows[1]["id"]]
    config["functionProtection"]["overrides"]={rows[1]["id"]:dict(policy="excluded",reason="unsupported")}
    assert scan(0)["excluded"]==1
    config["budget"]=1
    assert scan(0)["eligible"]==0
