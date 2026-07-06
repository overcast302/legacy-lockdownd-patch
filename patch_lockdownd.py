# Patch iOS 5?, 6 lockdownd to force should_hactivate=1 so the device hactivates.

import argparse, os, shutil, subprocess, sys
from tempfile import TemporaryDirectory

SIG = [
    0x01, 0x46,                 # MOV R1, R0
    None, None, None, None,     # MOVW R0
    None, None, None, None,     # MOVT R0
    None, 0x73,                 # STRB R1, [R5,#off]
    0x78, 0x44,                 # ADD R0, PC
    None, None, None, None,     # BL
    0x02, 0x46,                 # MOV R2, R0  (patch site)
    None, None, None, None,     # MOVW R0
    None, None, None, None,     # MOVT R0
    None, None, None, None,     # MOVW R1
    None, None, None, None,     # MOVT R1
    0x78, 0x44,                 # ADD R0, PC
    0x79, 0x44,                 # ADD R1, PC
    None, 0x73,                 # STRB R2, [R5,#off]
]
PI = SIG.index(0x02)
ORIG, NEW = b"\x02\x46", b"\x01\x22"


def find(d, sig):
    n, fx = len(sig), [(j, b) for j, b in enumerate(sig) if b is not None]
    return [i for i in range(len(d) - n + 1) if all(d[i + j] == b for j, b in fx)]


def patch(d):
    ps = list(SIG); ps[PI], ps[PI + 1] = NEW
    if find(d, ps):
        print("[*] already patched", file=sys.stderr); return False
    hits = find(d, SIG)
    if len(hits) != 1:
        sys.exit(f"[!] {'no' if not hits else 'ambiguous'} signature match, not applicable lockdownd?")
    off = hits[0] + PI
    assert d[off:off + 2] == ORIG, f"unexpected bytes: {d[off:off+2].hex()}"
    d[off:off + 2] = NEW
    print(f"[*] patched @ 0x{off:x}: {ORIG.hex()} -> {NEW.hex()}", file=sys.stderr)
    return True


def resign(p):
    if not shutil.which("codesign"):
        print("[*] codesign absent - re-sign on-device (e.g. ldid -S)", file=sys.stderr); return
    with TemporaryDirectory() as td:
        e = os.path.join(td, "e.plist")
        has = subprocess.run(["codesign", "-d", "--entitlements", f":{e}", p],
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode == 0
        cmd = ["codesign", "-f", "-s", "-"] + (["--entitlements", e] if has else []) + [p]
        subprocess.run(cmd, stderr=subprocess.PIPE, check=True)
        subprocess.run(["codesign", "-v", p], check=True)
        print(f"[*] re-signed ad-hoc{' +entitlements' if has else ''}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description="Patch lockdownd to force should_hactivate=1.")
    ap.add_argument("input", nargs="?", default="lockdownd")
    ap.add_argument("-o", "--output", default="lockdownd_patched")
    ap.add_argument("--no-resign", action="store_true")
    a = ap.parse_args()
    d = bytearray(open(a.input, "rb").read())
    print(f"[*] loaded {a.input} ({len(d)}B)", file=sys.stderr)
    changed = patch(d)
    open(a.output, "wb").write(d)
    print(f"[*] wrote {a.output} ({len(d)}B)", file=sys.stderr)
    if changed and not a.no_resign:
        resign(a.output)


if __name__ == "__main__":
    main()
