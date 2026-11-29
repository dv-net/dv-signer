#!/usr/bin/env python3
"""Search the memory of a running process for a secret (e.g. a test master password).

Dev tool for checking how many copies of a secret dv-signer keeps in memory.
Run as root: dv-signer sets PR_SET_DUMPABLE=0, so other processes of the same
user can not read its memory (that is the first thing to verify: without root
opening /proc/<pid>/mem must fail with "Permission denied").

The secret is read with a hidden prompt, never from argv (shell history, ps).
Use only a test vault and a throwaway password: anyone who can run this as
root can read every secret of the process, including DEK and identity key.

    sudo python3 -I scripts/memscan.py <pid>
    sudo python3 -I scripts/memscan.py <pid> --context 16   # show bytes around each hit
"""

import argparse
import getpass
import re
import sys


def regions(pid):
    with open(f"/proc/{pid}/maps") as maps:
        for line in maps:
            fields = line.split()
            addr, perms = fields[0], fields[1]
            if "r" not in perms:
                continue
            start, end = (int(x, 16) for x in addr.split("-"))
            name = fields[5] if len(fields) > 5 else "[anon]"
            yield start, end, perms, name


def printable(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pid", type=int)
    p.add_argument("--context", type=int, default=0, help="bytes to show before/after a hit (masked secret)")
    args = p.parse_args()

    needle = getpass.getpass("Secret to search for: ").encode()
    if len(needle) < 8:
        sys.exit("secret too short: use a long unique test value to avoid false hits")

    hits = 0
    skipped = 0
    try:
        mem = open(f"/proc/{args.pid}/mem", "rb", 0)
    except PermissionError:
        sys.exit("permission denied: run as root (the process is non-dumpable, as intended)")

    with mem:
        for start, end, perms, name in regions(args.pid):
            try:
                mem.seek(start)
                data = mem.read(end - start)
            except OSError:
                skipped += 1  # [vvar], guard pages, etc.
                continue
            for m in re.finditer(re.escape(needle), data):
                hits += 1
                line = f"{start + m.start():#x}  {perms}  {name}"
                if args.context:
                    a = max(0, m.start() - args.context)
                    b = min(len(data), m.end() + args.context)
                    line += f"  |{printable(data[a:m.start()])}<SECRET>{printable(data[m.end():b])}|"
                print(line)

    print(f"hits: {hits}  (unreadable regions skipped: {skipped})")


if __name__ == "__main__":
    main()
