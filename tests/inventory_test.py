import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "functions"))
from inventory import collect, report, ROOT

rows, units, _ = collect(ROOT/"examples/project.json", Path(sys.argv[1]))
assert len(units)==2
assert {"CONSTRUCTOR","DESTRUCTOR","CXX_METHOD","LAMBDA_EXPR","FUNCTION_TEMPLATE"} <= {x["kind"] for x in rows.values()}
assert sum(x["name"].startswith("mix(") for x in rows.values()) == 2
assert report(rows)["protected"]==0
next(iter(rows.values()))["policy"]="required"
assert len(report(rows)["failed"])==1
