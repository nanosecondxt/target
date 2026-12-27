import json
from pathlib import Path
import statistics
import subprocess
import sys
import time

directory = Path(sys.argv[1]).resolve()
samples=[]
for _ in range(15):
    now=time.perf_counter_ns()
    subprocess.run([directory/"centerra.exe","--version"],check=True,stdout=subprocess.DEVNULL)
    samples.append(time.perf_counter_ns()-now)
runs=[json.loads(subprocess.check_output([directory/"centerra_bench.exe"])) for _ in range(5)]
def median(values):
    if isinstance(values[0],dict):
        return {k:median([v[k] for v in values]) for k in values[0]}
    return statistics.median(values)
print(json.dumps(dict(cliStartupMedianNs=median(samples),trials=len(runs),metrics=median(runs)),indent=2))
