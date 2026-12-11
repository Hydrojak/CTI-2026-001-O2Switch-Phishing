import unittest,sys,json,csv,re,tempfile,hashlib
from pathlib import Path
from xml.etree import ElementTree
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from analyze import analyze
from verify import verify
class RepositoryTests(unittest.TestCase):
    def test_mime(self):
        x=analyze(b'Content-Type: text/html\n\n<html><img width="1" height="1" src="https://example.invalid/pixel"><a href="https://example.invalid/">test</a></html>')
        self.assertEqual(x['parts'][0]['remote_1x1'],1); self.assertEqual(x['parts'][0]['external_links'],1)
    def test_svg(self):
        x=analyze(b'Content-Type: text/html\n\n<img src="data:image/svg+xml;base64,PHN2Zy8+">')
        self.assertEqual(x['parts'][0]['svg'][0]['bytes'],6)
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'a').write_bytes(b'a'); (p/'manifest').write_text(hashlib.sha256(b'a').hexdigest()+'  a\n'); self.assertTrue(verify(p/'manifest')); (p/'a').write_bytes(b'b'); self.assertFalse(verify(p/'manifest'))
    def test_csv(self):
        with (ROOT/'iocs/indicators.csv').open() as f: rows=list(csv.DictReader(f))
        self.assertEqual(len(rows),13); self.assertEqual(sum(r['use']=='exact-match' for r in rows),2)
    def test_bundle_references(self):
        b=json.loads((ROOT/'iocs/stix-bundle.json').read_text()); ids={x['id'] for x in b['objects']}; self.assertEqual(len(ids),len(b['objects']))
        for x in b['objects']:
            self.assertTrue(set(x.get('object_refs',[]))<=ids)
            if x['type']=='indicator': self.assertRegex(x['pattern'],r"^\[file:hashes\.'SHA-256' = '[a-f0-9]{64}'\]$")
    def test_diagrams(self):
        for p in (ROOT/'diagrams').glob('*.svg'): ElementTree.parse(p)
    def test_domain_regex(self):
        pattern=(ROOT/'detection/domain-pattern.txt').read_text().splitlines()[0]; self.assertIsNotNone(re.fullmatch(pattern,'a'*15+'-'+'b'*7+'.led24.koeln')); self.assertIsNone(re.fullmatch(pattern,'www.led24.koeln'))
    def test_sigma(self):
        try: import yaml
        except ImportError: self.skipTest('PyYAML missing')
        x=yaml.safe_load((ROOT/'detection/phishing.sigma.yml').read_text()); self.assertEqual(x['detection']['condition'],'mailer and tracking')
if __name__=='__main__': unittest.main()
