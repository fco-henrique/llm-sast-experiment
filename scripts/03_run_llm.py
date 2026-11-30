import argparse, csv, hashlib, json, os, random, re, shutil, subprocess, tempfile, time
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
def read(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def dump(p,x):
    tmp=p.with_name(p.name+'.tmp')
    with tmp.open('w',encoding='utf-8',newline='\n') as f:
        json.dump(x,f,ensure_ascii=False,indent=2)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp,p)
def sha(b): return hashlib.sha256(b).hexdigest()
def events(b):
    s=b.decode('utf-16' if b.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig')
    a=[json.loads(l) for l in s.splitlines() if l.strip()]
    if not a or not all(isinstance(x,dict) for x in a): raise ValueError('empty or malformed events')
    return a

def inspect(provider,a):
    calls=[]; unknown=[]; session=None; model=None; response=None; usage=None; turns=None
    if provider=='gpt':
        for x in a:
            t=x.get('type')
            if t in ('item.started','item.updated','item.completed'):
                i=x.get('item',{}); k=i.get('type')
                if k in ('mcp_tool_call','command_execution','web_search','file_change','dynamic_tool_call','collab_tool_call','tool_call'): calls.append(k)
                elif k not in ('agent_message','reasoning','error'): unknown.append(str(k))
                elif k=='error': unknown.append('item.error')
            elif t not in ('thread.started','turn.started','turn.completed'): unknown.append(str(t))
        starts=[x for x in a if x.get('type')=='thread.started']; ends=[x for x in a if x.get('type')=='turn.completed']
        if len(starts)==1: session=starts[0].get('thread_id')
        if len(ends)==1: usage=ends[0].get('usage')
        turns=sum(x.get('type')=='turn.started' for x in a)
        msgs=[x['item'].get('text') for x in a if x.get('type')=='item.completed' and x.get('item',{}).get('type')=='agent_message']
        if msgs: response=msgs[-1]
        complete=bool(session and turns==1 and len(ends)==1 and a[0].get('type')=='thread.started' and a[-1].get('type')=='turn.completed')
    else:
        for x in a:
            t=x.get('event')
            if t=='step_update':
                s=x.get('step_update',{}); k=s.get('step_type')
                if k=='tool' or s.get('tool_name') or s.get('tool_info'): calls.append(s.get('tool_name','tool'))
                elif k not in ('user_input','agent_response','finish'): unknown.append(str(k))
            elif t not in ('init','result'): unknown.append(str(t))
        starts=[x for x in a if x.get('event')=='init']; ends=[x for x in a if x.get('event')=='result']
        if len(starts)==1: session=starts[0].get('conversation_id'); model=starts[0].get('init',{}).get('model')
        r=ends[0].get('result',{}) if len(ends)==1 else {}; response=r.get('structured_output'); usage=r.get('usage'); turns=r.get('num_turns')
        complete=bool(session and model and r.get('conversation_id')==session and r.get('status')=='SUCCESS' and a[0].get('event')=='init' and a[-1].get('event')=='result' and any(x.get('step_update',{}).get('step_type')=='finish' and x['step_update'].get('state')=='DONE' for x in a) and all(x.get('step_update',{}).get('conversation_id',session)==session for x in a))
    return dict(calls=calls,unknown=unknown,session=session,observed_model=model,response=response,usage=usage,internal_turns=turns,complete=complete)

def classify(provider,a,case,model,final=None):
    d=inspect(provider,a); r=d.pop('response'); status='valid'; verdict=None
    if d['calls']: status='contaminated'
    elif not d['complete'] or d['unknown']: status='invalid_log'
    elif d['observed_model'] is not None and d['observed_model']!=model: status='model_mismatch'
    else:
        try:
            if isinstance(r,str): r=json.loads(r)
            if final is not None and r!=final: raise ValueError('final mismatch')
            if not isinstance(r,dict) or set(r)!={'case_id','cwe','verdict','location','justification'} or r['case_id']!=case['case_id'] or type(r['cwe']) is not int or r['cwe']!=case['cwe'] or r['verdict'] not in ('vulnerable','not_vulnerable','inconclusive') or not all(isinstance(r[k],str) and r[k].strip() for k in ('location','justification')): raise ValueError('schema')
            verdict=r['verdict']; status='model_inconclusive' if verdict=='inconclusive' else 'valid'
        except (ValueError,TypeError,KeyError): status='invalid_response'
    return dict(d,status=status,verdict=verdict,response=r)

def executable(name):
    p=shutil.which(name+'.exe') or shutil.which(name+'.cmd') or shutil.which(name)
    if not p: raise ValueError('Executable not found: '+name)
    # npm codex uses a cmd shim on Windows. Prefer the native executable behind it if available.
    if os.name=='nt' and name=='codex' and Path(p).suffix.lower()=='.cmd':
        node=shutil.which('node.exe') or shutil.which('node')
        js=Path(p).parent/'node_modules/@openai/codex/bin/codex.js'
        if node and js.is_file(): return [node,str(js)]
        raise ValueError('Codex npm shim found but JS entrypoint missing; inspect installation')
    return [p]

def env_clean():
    e=os.environ.copy()
    for k in ('OPENAI_API_KEY','GEMINI_API_KEY','GOOGLE_API_KEY','GOOGLE_GENAI_USE_VERTEXAI','GOOGLE_GENAI_USE_GCA'): e.pop(k,None)
    e['PYTHONIOENCODING']='utf-8'; return e

def version(cmd,expected,env):
    p=subprocess.run(cmd+['--version'],capture_output=True,timeout=30,env=env)
    s=(p.stdout+p.stderr).decode('utf-8',errors='replace')
    if p.returncode or not re.search(r'(?<![\d.])'+re.escape(expected)+r'(?![\d.\w-])',s): raise ValueError('CLI version differs: '+s)
    return s.strip()

def prepare(phase):
    cfg=read(ROOT/'config/experiment.json')['llm']; template=(ROOT/'config/prompt.txt').read_text(encoding='utf-8-sig'); schema=ROOT/'config/response_schema.json'; settings=ROOT/'config/agy-settings.json'
    if template.count('{{CASE_JSON}}')!=1: raise ValueError('prompt placeholder')
    read(schema); read(settings)
    if cfg['repetitions']!=3 or cfg['concurrency']!=1 or cfg['automatic_retries'] or cfg['external_tools_allowed'] or not cfg['independent_sessions']: raise ValueError('protocol mismatch')
    rows=list(csv.DictReader((ROOT/'dataset/manifest.csv').open(encoding='utf-8-sig',newline=''))); rows=[r for r in rows if r['split']==phase]; cases={}
    for r in rows:
        cid=r['case_id']; p=ROOT/'inputs'/phase/(cid+'.json'); b=p.read_bytes(); c=json.loads(b.decode('utf-8-sig'))
        if sha(b)!=r['input_hash'] or set(c)!={'case_id','cwe','environment','source','context'} or c['case_id']!=cid or c['cwe']!=int(r['cwe']) or cid in cases: raise ValueError('input mismatch: '+cid)
        if not isinstance(c['source'],str) or not isinstance(c['environment'],dict) or not isinstance(c['context'],list) or not all(isinstance(x,dict) and set(x)=={'file','content'} and all(isinstance(v,str) for v in x.values()) for x in c['context']): raise ValueError('input shape')
        cases[cid]=c
    if len(cases)!={'pilot':6,'main':60}[phase]: raise ValueError('case count')
    order=[(cid,r) for cid in sorted(cases) for r in range(1,4)]; rng=random.Random(cfg['execution_seed']); rng.shuffle(order); first=rng.choice(['gpt','gemini']); second='gemini' if first=='gpt' else 'gpt'; schedule=[dict(case_id=c,round=r,provider=p) for c,r in order for p in (first,second)]
    return cfg,template,schema,settings,cases,schedule

def gemini_transport(command,model,effort,local,timeout,prompt):
    args=command+['--input-format','stream-json','--output-format','stream-json','--model',model,'--effort',effort,'--sandbox','--disable-slash-commands','--settings',str(local/'settings.json'),'--json-schema',str(local/'schema.json'),'--print-timeout',str(timeout)+'s','--print=']
    payload={'event':'user','message':{'content':prompt}}
    return args,(json.dumps(payload,ensure_ascii=False)+'\n').encode('utf-8')

def run_one(job,cfg,template,schema,settings,cases,base,commands,env):
    provider=job['provider']; case=cases[job['case_id']]; pc=cfg[provider]; model=pc['requested_model']; folder=base/f"{job['case_id']}-{job['round']}-{provider}"; folder.mkdir(); prompt=template.replace('{{CASE_JSON}}',json.dumps(case,ensure_ascii=False,indent=2)); (folder/'prompt.txt').write_bytes(prompt.encode('utf-8')); meta=dict(job,requested_model=model,started_at=datetime.now(timezone.utc).isoformat(),prompt_hash=sha(prompt.encode()),cli_version=pc['cli_version']); dump(folder/'started.json',meta)
    version(commands[provider],pc['cli_version'],env)
    start=time.monotonic(); out=b''; err=b''; code=None; timed=False
    with tempfile.TemporaryDirectory(prefix='llm-study-') as cwd:
        local=Path(cwd); shutil.copyfile(schema,local/'schema.json'); shutil.copyfile(settings,local/'settings.json')
        if provider=='gpt': args=commands[provider]+['exec','--model',model,'--ephemeral','--ignore-user-config','--ignore-rules','--sandbox','read-only','--skip-git-repo-check','--cd',cwd,'--output-schema',str(local/'schema.json'),'--output-last-message',str(local/'response.json'),'--json','-c','model_reasoning_effort="'+pc['reasoning_effort']+'"','-c','approval_policy="never"','-c','web_search="disabled"','-c','mcp_servers={}','--disable','shell_tool','--disable','unified_exec','-']; stdin=prompt.encode('utf-8')
        else:
            args,stdin=gemini_transport(commands[provider],model,pc['reasoning_effort'],local,cfg['timeout_seconds'],prompt)
        dump(folder/'command.json',args)
        (folder/'stdin.bin').write_bytes(stdin)
        # Stream raw output to disk, including partial events if the parent is interrupted.
        with (folder/'execution.jsonl').open('wb') as stdout, (folder/'stderr.log').open('wb') as stderr:
            try:
                proc=subprocess.Popen(args,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=stdout,stderr=stderr)
                try: proc.communicate(stdin,timeout=cfg['timeout_seconds'])
                except subprocess.TimeoutExpired:
                    timed=True
                    if os.name=='nt': subprocess.run(['taskkill','/PID',str(proc.pid),'/T','/F'],capture_output=True,timeout=15)
                    else: proc.kill()
                    proc.communicate(timeout=15)
                code=proc.returncode
            except OSError as ex:
                if 'proc' in locals() and proc.poll() is None: raise
                stderr.write(str(ex).encode())
        out=(folder/'execution.jsonl').read_bytes()
        final=None
        if (local/'response.json').exists():
            shutil.copyfile(local/'response.json',folder/'response.json')
            try: final=read(local/'response.json')
            except ValueError: pass
        try: result=classify(provider,events(out),case,model,final)
        except (ValueError,TypeError,KeyError,AttributeError): result={'status':'invalid_log','verdict':None,'session':None}
        if result['status']!='contaminated':
            if timed: result.update(status='timeout',verdict=None)
            elif code!=0: result.update(status='execution_error',verdict=None)
            elif provider=='gpt' and final is None: result.update(status='invalid_response',verdict=None)
        meta.update(result,exit_code=code,timed_out=timed,duration_seconds=time.monotonic()-start,finished_at=datetime.now(timezone.utc).isoformat()); dump(folder/'result.json',meta)
    return meta

def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT,stderr=subprocess.STDOUT).decode('utf-8').strip()

def frozen_snapshot(commit,cases):
    if not re.fullmatch(r'[0-9a-f]{40}',commit or '') or git('rev-parse','HEAD')!=commit:
        raise ValueError('Exact frozen Git HEAD required')
    if git('status','--porcelain','--untracked-files=no'):
        raise ValueError('Tracked experiment files modified')
    rels=['config/experiment.json','config/prompt.txt','config/response_schema.json',
          'config/agy-settings.json','dataset/manifest.csv','scripts/03_run_llm.py',
          'scripts/02_run_sast.py','tests/test_llm.py','tests/test_sast.py',
          'docs/protocol.md','docs/execution.md']
    rels += ['inputs/main/'+cid+'.json' for cid in sorted(cases)]
    git('ls-files','--error-unmatch','--',*rels)
    return {rel:sha((ROOT/rel).read_bytes()) for rel in rels}

def job_folder(batch,job):
    return batch/f"{job['case_id']}-{job['round']}-{job['provider']}"

def collect_records(batch,schedule,recover=False):
    records=[]; seen=set(); pending=[]
    for job in schedule:
        folder=job_folder(batch,job)
        if not folder.exists():
            pending.append(job); continue
        f=folder/'result.json'
        if not f.is_file():
            if not recover: raise ValueError('Started job without final result: '+folder.name)
            # A directory is an irreversible reservation; never resend even if launch is uncertain.
            meta=dict(job,status='interrupted',verdict=None,session=None,
                      reason='Reserved before interruption; actual dispatch uncertain; no retry')
            if (folder/'started.json').is_file():
                try: meta={**read(folder/'started.json'),**meta}
                except (ValueError,OSError): pass
            dump(f,meta)
        meta=read(f)
        if any(meta.get(k)!=v for k,v in job.items()): raise ValueError('Result/job mismatch: '+folder.name)
        session=meta.get('session'); key=(job['provider'],session)
        if session and key in seen:
            meta.update(status='invalid_log',verdict=None,duplicate_session=True); dump(f,meta)
        if session: seen.add(key)
        records.append(meta)
    return records,pending

def checkpoint(batch,schedule,recover=False):
    records,pending=collect_records(batch,schedule,recover)
    dump(batch/'results.json',records)
    dump(batch/'pending.json',[dict(j,status='not_executed') for j in pending])
    dump(batch/'progress.json',{'planned':len(schedule),'recorded':len(records),
         'pending':len(pending),'completed':not pending})
    return records,pending

def run_main(a,cfg,t,s,g,cases,schedule,cmds,env,snapshot):
    base=ROOT/'raw/main/llm'; base.mkdir(parents=True,exist_ok=True)
    lock=base/'.collection-lock'
    try: lock.mkdir()
    except FileExistsError: raise SystemExit('Collection locked. Verify no executor/CLI is running before manual lock recovery.')
    try:
        dump(lock/'owner.json',{'pid':os.getpid(),'started_at':datetime.now(timezone.utc).isoformat()})
        batches=[x for x in base.iterdir() if x!=lock]
        if a.resume:
            if len(batches)!=1 or not batches[0].is_dir() or batches[0].name!=a.resume:
                raise ValueError('Resume requires exact existing unique batch ID')
            batch=batches[0]
            if read(batch/'freeze.json')!={'commit':a.freeze_commit,'hashes':snapshot} or read(batch/'schedule.json')!=schedule or read(batch/'configuration.json')!=cfg:
                raise ValueError('Frozen inputs or schedule differ from original batch')
        else:
            if batches: raise ValueError('Main artifacts already exist; use explicit resume, never start a new batch')
            batch=base/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'); batch.mkdir()
            dump(batch/'freeze.json',{'commit':a.freeze_commit,'hashes':snapshot})
            dump(batch/'schedule.json',schedule); dump(batch/'configuration.json',cfg)
            for f in (s,g,ROOT/'config/prompt.txt',ROOT/'dataset/manifest.csv'):
                shutil.copyfile(f,batch/f.name)
        print('Artifacts:',batch,flush=True)
        records,pending=checkpoint(batch,schedule,recover=bool(a.resume))
        for job in pending:
            if frozen_snapshot(a.freeze_commit,cases)!=snapshot: raise ValueError('Frozen files changed')
            i=schedule.index(job)+1
            print(f'[{i}/{len(schedule)}] {job["provider"]} {job["case_id"]} round {job["round"]}',flush=True)
            try:
                meta=run_one(job,cfg,t,s,g,cases,batch,cmds,env)
            except (Exception,KeyboardInterrupt) as exc:
                dump(batch/'interruption.json',{'job':job,'error':str(exc),'at':datetime.now(timezone.utc).isoformat()})
                # Do not mark the reserved job complete until explicit resume, after process review.
                raise
            records,_=checkpoint(batch,schedule)
            meta=next(r for r in records if all(r.get(k)==v for k,v in job.items()))
            if meta['status'] in ('timeout','execution_error','model_mismatch','invalid_log'):
                print('Main stopped for operational review:',meta['status'],flush=True); break
        if frozen_snapshot(a.freeze_commit,cases)!=snapshot: raise ValueError('Frozen files changed during collection')
        records,pending=checkpoint(batch,schedule)
        print('Recorded:',len(records),'Pending:',len(pending))
        print('Artifacts:',batch)
    finally:
        # Keep the lock on abnormal termination where a child process might survive.
        import sys
        if sys.exc_info()[0] is None: shutil.rmtree(lock)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--phase',choices=['pilot','main'],default='pilot')
    p.add_argument('--preflight',action='store_true')
    p.add_argument('--run-pilot',action='store_true')
    p.add_argument('--run-main',action='store_true')
    p.add_argument('--freeze-commit')
    p.add_argument('--resume',metavar='BATCH_ID')
    a=p.parse_args()
    if sum((a.preflight,a.run_pilot,a.run_main))!=1: p.error('Choose one mode')
    if a.run_pilot and a.phase!='pilot': p.error('Pilot mode requires pilot phase')
    if a.run_main and (a.phase!='main' or not a.freeze_commit): p.error('Main requires --phase main and --freeze-commit')
    if a.resume and not a.run_main: p.error('Resume requires --run-main')
    cfg,t,s,g,cases,schedule=prepare(a.phase)
    env=env_clean()
    cmds={k:executable(cfg[k]['interface']) for k in ('gpt','gemini')}
    print({k:version(cmds[k],cfg[k]['cli_version'],env) for k in cmds})
    print('Cases:',len(cases),'planned queries:',len(schedule))
    lengths=[len(gemini_transport(['agy'],cfg['gemini']['requested_model'],cfg['gemini']['reasoning_effort'],Path('.'),cfg['timeout_seconds'],t.replace('{{CASE_JSON}}',json.dumps(c,ensure_ascii=False,indent=2)))[1]) for c in cases.values()]
    print('Largest Gemini NDJSON payload:',max(lengths),'bytes')
    snapshot=frozen_snapshot(a.freeze_commit,cases) if a.phase=='main' and a.freeze_commit else None
    if a.preflight:
        print('Preflight finished; no queries sent. NDJSON contract validated by synthetic canary.')
        return
    if a.run_main:
        run_main(a,cfg,t,s,g,cases,schedule,cmds,env,snapshot); return
    base=ROOT/'raw/pilot/llm'
    base.mkdir(parents=True,exist_ok=True)
    # Refuse new collections if an earlier batch exists; no implicit reruns.
    if any(base.iterdir()): raise SystemExit('Pilot artifacts already exist; inspect before any continuation.')
    batch=base/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    batch.mkdir()
    dump(batch/'schedule.json',schedule)
    dump(batch/'configuration.json',cfg)
    for f in (s,g,ROOT/'config/prompt.txt',ROOT/'dataset/manifest.csv'):
        shutil.copyfile(f,batch/f.name)
    seen=set()
    records=[]
    for i,job in enumerate(schedule,1):
        print(f'[{i}/{len(schedule)}] {job["provider"]} {job["case_id"]} round {job["round"]}',flush=True)
        try:
            meta=run_one(job,cfg,t,s,g,cases,batch,cmds,env)
        except Exception as exc:
            dump(batch/'interruption.json',{'job':job,'error':str(exc)})
            raise
        session=meta.get('session')
        if session and (job['provider'],session) in seen:
            meta.update(status='invalid_log',verdict=None,duplicate_session=True)
            dump(batch/f"{job['case_id']}-{job['round']}-{job['provider']}"/'result.json',meta)
        if session: seen.add((job['provider'],session))
        records.append(meta)
        dump(batch/'results.json',records)
        if meta['status'] in ('timeout','execution_error','model_mismatch','invalid_log'):
            print('Pilot stopped for operational review:',meta['status'])
            break
    dump(batch/'progress.json',{'planned':len(schedule),'attempted':len(records),'completed':len(records)==len(schedule)})
    print('Artifacts:',batch)
if __name__=='__main__': main()
