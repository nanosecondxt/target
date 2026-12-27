import subprocess,sys
for filename in sys.argv[2:]:
    data=subprocess.check_output([sys.argv[1],"/headers","/loadconfig",filename])
    for marker in (b"High Entropy Virtual Addresses",b"Dynamic base",b"NX compatible",
                   b"Control Flow Guard",b"CET compatible",b"Security Cookie",b"CF instrumented"):
        if marker not in data:
            raise SystemExit(f"{filename} missing {marker}")
