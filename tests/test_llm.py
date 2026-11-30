import importlib.util, json, unittest, zipfile, os, tempfile
from unittest.mock import patch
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
    def test_recovery_never_requeues_reserved_job(self):
        jobs=[dict(case_id='J001',round=i,provider='gpt') for i in (1,2,3)]
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            m.job_folder(base,jobs[0]).mkdir()
            m.dump(m.job_folder(base,jobs[0])/'result.json',dict(jobs[0],status='valid',session='s1',verdict='vulnerable'))
            m.job_folder(base,jobs[1]).mkdir()
            with self.assertRaises(ValueError): m.checkpoint(base,jobs)
            records,pending=m.checkpoint(base,jobs,recover=True)
            self.assertEqual([r['status'] for r in records],['valid','interrupted'])
            self.assertEqual(pending,[jobs[2]])
            self.assertEqual(m.read(base/'pending.json'),[dict(jobs[2],status='not_executed')])
            self.assertEqual(m.checkpoint(base,jobs)[1],[jobs[2]])
    def test_duplicate_session_across_resume(self):
        jobs=[dict(case_id='J001',round=i,provider='gemini') for i in (1,2)]
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            for j in jobs:
                folder=m.job_folder(base,j); folder.mkdir()
                m.dump(folder/'result.json',dict(j,status='valid',session='same',verdict='vulnerable'))
            records,pending=m.checkpoint(base,jobs)
            self.assertEqual([r['status'] for r in records],['valid','invalid_log'])
            self.assertFalse(pending)
            self.assertIsNone(records[1]['verdict'])
    def test_freeze_rejects_wrong_head_and_dirty_tree(self):
        commit='a'*40
        with patch.object(m,'git',return_value='b'*40):
            with self.assertRaises(ValueError): m.frozen_snapshot(commit,{})
        with patch.object(m,'git',side_effect=[commit,' M config/prompt.txt']):
            with self.assertRaises(ValueError): m.frozen_snapshot(commit,{})
    def test_result_job_mismatch(self):
        job=dict(case_id='J001',round=1,provider='gpt')
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); folder=m.job_folder(base,job); folder.mkdir()
            m.dump(folder/'result.json',dict(job,round=2,status='valid'))
            with self.assertRaises(ValueError): m.checkpoint(base,[job])
    def test_atomic_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'state.json'; m.dump(path,{'v':1}); m.dump(path,{'v':2})
            self.assertEqual(m.read(path),{'v':2})
            self.assertFalse(path.with_name('state.json.tmp').exists())
if __name__=='__main__': unittest.main()

