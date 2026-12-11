#!/usr/bin/env python3
"""Verify GNU sha256sum manifest without modifying evidence."""
import hashlib,sys,re
from pathlib import Path

def verify(manifest):
    root=manifest.resolve().parent; ok=True
    for line in manifest.read_text().splitlines():
        m=re.fullmatch(r'([a-fA-F0-9]{64}) [ *](.+)',line)
        if not m: raise ValueError('Unsupported manifest line')
        path=(root/m[2]).resolve()
        if not path.is_relative_to(root): raise ValueError('Path outside evidence directory')
        good=path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest()==m[1].lower()
        print(f'{m[2]}: {"OK" if good else "FAIL"}'); ok &= good
    return ok
if __name__=='__main__': sys.exit(0 if verify(Path(sys.argv[1])) else 1)
