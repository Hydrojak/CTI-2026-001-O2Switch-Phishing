#!/usr/bin/env python3
"""Offline MIME inventory; output deliberately excludes URLs, headers and identifiers."""
import argparse, base64, hashlib, json
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit

def digest(data): return hashlib.sha256(data).hexdigest()
class Inventory(HTMLParser):
    def __init__(self):
        super().__init__(); self.tags=Counter(); self.svg=[]; self.pixels=0; self.links=0
    def handle_starttag(self, tag, attrs):
        self.tags[tag]+=1; a=dict(attrs)
        if tag=='a' and (a.get('href') or '').startswith(('http://','https://')): self.links+=1
        if tag=='img':
            src=a.get('src') or ''
            if src.startswith('data:image/svg+xml;base64,'):
                try:
                    b=base64.b64decode(src.split(',',1)[1],validate=True); self.svg.append({'bytes':len(b),'sha256':digest(b)})
                except ValueError: pass
            if a.get('width')=='1' and a.get('height')=='1' and src.startswith(('http://','https://')): self.pixels+=1

def analyze(raw):
    msg=BytesParser(policy=policy.default).parsebytes(raw); result={'sha256':digest(raw),'parts':[]}
    for p in msg.walk():
        if p.is_multipart(): continue
        b=p.get_payload(decode=True) or b''; x={'type':p.get_content_type(),'bytes':len(b),'sha256':digest(b)}
        if x['type']=='text/html':
            a=Inventory(); a.feed(b.decode(p.get_content_charset() or 'utf-8',errors='replace')); x.update(tags=dict(a.tags),svg=a.svg,remote_1x1=a.pixels,external_links=a.links)
        result['parts'].append(x)
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('eml',type=Path); args=p.parse_args(); print(json.dumps(analyze(args.eml.read_bytes()),indent=2))
