import importlib.util, json, unittest, zipfile, os
from pathlib import Path
p=Path(__file__).resolve().parents[1]/'scripts/03_run_llm.py'
if not p.exists(): p=Path(__file__).with_name('03_run_llm.py')
s=importlib.util.spec_from_file_location('llm',p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
class TestLLM(unittest.TestCase):
    def test_real_canaries(self):
        zpath=Path(os.environ.get('CANARY_ZIP','canary-validation.zip'))
        if not zpath.exists(): self.skipTest('CANARY_ZIP not present')
        with zipfile.ZipFile(zpath) as z:
            n=0
            for f in z.namelist():
                if not f.endswith('execution.jsonl'): continue
                a=m.events(z.read(f)); provider='gemini' if 'gemini' in f else 'gpt'; d=m.inspect(provider,a)
                expected='C03_web' in f or (provider=='gemini' and ('C03_file' in f or 'C03_command' in f))
                with self.subTest(file=f):
                    self.assertEqual(bool(d['calls']),expected); self.assertTrue(d['complete']); self.assertFalse(d['unknown'])
                n+=1
            self.assertEqual(n,14)
    def test_bad_log(self):
        with self.assertRaises(ValueError): m.events(b'not json')
    def test_empty_log(self):
        with self.assertRaises(ValueError): m.events(b'')
    def test_unknown(self):
        self.assertTrue(m.inspect('gpt',[{'type':'new_unknown'}])['unknown'])
    def test_init_is_not_call(self):
        self.assertFalse(m.inspect('gemini',[{'event':'init','init':{'tools':['search_web']}}])['calls'])
    def test_blocked_call(self):
        self.assertTrue(m.inspect('gemini',[{'event':'step_update','step_update':{'step_type':'tool','state':'ERROR'}}])['calls'])
    def test_truncated(self):
        self.assertFalse(m.inspect('gpt',[{'type':'thread.started','thread_id':'a'}])['complete'])
    def test_transport_payload(self):
        prompt='á\\n'+('texto '*20000)+'END'
        args,b=m.gemini_transport(['agy'],'model','medium',Path('.'),180,prompt)
        self.assertEqual(args[-1],'--print=')
        self.assertEqual(json.loads(b),{'event':'user','message':{'content':prompt}})
        self.assertEqual(len(b.splitlines()),1)
        self.assertNotIn(prompt,args)
    def test_real_transport(self):
        zpath=Path(os.environ.get('TRANSPORT_ZIP','transport-test-v3.zip'))
        if not zpath.exists(): self.skipTest('TRANSPORT_ZIP not present')
        successes=0
        with zipfile.ZipFile(zpath) as z:
            for f in z.namelist():
                if not f.endswith('execution.jsonl') or not z.read(f): continue
                d=m.inspect('gemini',m.events(z.read(f)))
                if not d['complete']: continue
                expected=z.read(f.replace('execution.jsonl','expected_marker.txt')).decode().strip()
                self.assertEqual(d['response'],{'marker':expected})
                self.assertFalse(d['calls'])
                self.assertFalse(d['unknown'])
                successes+=1
        self.assertEqual(successes,1)
if __name__=='__main__': unittest.main()

