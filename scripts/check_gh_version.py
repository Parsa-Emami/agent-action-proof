import re
import subprocess
import sys


def accepted(value):
    match=re.match(r"^gh version ([0-9]+)\.([0-9]+)\.([0-9]+)(?:\s|$)",value)
    return match is not None and tuple(map(int,match.groups()))>=(2,102,0)


def main():
    result=subprocess.run(["gh","--version"],capture_output=True,text=True,timeout=10,check=True)
    if not accepted(result.stdout):
        print("attestation verifier below reviewed minimum 2.102.0",file=sys.stderr)
        return 1
    print("GitHub CLI attestation verifier minimum accepted")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
