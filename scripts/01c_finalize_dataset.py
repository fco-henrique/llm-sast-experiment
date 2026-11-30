"""Finalize reviewed cases only; no model or SAST calls."""
import csv, json, hashlib, random, re, shutil, argparse
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter
from importlib import import_module
T=import_module('01_prepare_dataset')
ROOT, BASE=T.ROOT,T.BASE
D=ROOT/'dataset'
def read(p):
    with p.open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def sha(b): return hashlib.sha256(b).hexdigest()
def local(rel):
    p=(BASE/rel).resolve()
    if not p.is_relative_to(BASE.resolve()) or not p.is_file(): raise ValueError(f'Invalid context: {rel}')
    return p

def redact(text):
    # Remove non-license comments containing explicit safety hints, preserving line numbers.
    def sub(m):
        s=m.group()
        if s.startswith(('//','/*')) and not re.search(r'copyright|general public license|OWASP Benchmark Project',s,re.I) and re.search(r'\b(?:safe|unsafe|vulnerable|vulnerability|false positive|true positive|not vulnerable)\b',s,re.I):
            return re.sub(r'[^\r\n]',' ',s)
        return s
    out=T.TOKEN.sub(sub,text)
    def code_tokens(s): return [m.group() for m in T.TOKEN.finditer(s) if not m.group().isspace() and not m.group().startswith(('//','/*'))]
    if code_tokens(text)!=code_tokens(out): raise ValueError('Code tokens changed')
    return out

def main():
    a=argparse.ArgumentParser(); a.add_argument('--reviewer',required=True); args=a.parse_args()
    if not args.reviewer.strip(): raise SystemExit('Reviewer required')
    if T.git('rev-parse','HEAD')!=T.COMMIT or T.git('status','--porcelain'): raise SystemExit('Checkout changed')
    review=read(D/'review/review.csv'); queue={r['source_id']:r for r in read(D/'review/candidate_queue.csv')}; proposals={r['review_id']:r for r in read(D/'review/review_proposed.csv')}
    if len(review)!=66 or len(proposals)!=66: raise SystemExit('66 reviews required')
    if any(r['decision']!='approved' or not r['reason'].strip() for r in review): raise SystemExit('All 66 decisions must be explicitly approved with reasons; rejected cases require reserve procedure.')
    official={}
    with (BASE/'expectedresults-1.2.csv').open(encoding='utf-8-sig',newline='') as f:
        for row in csv.reader(l for l in f if l.strip() and not l.lstrip().startswith('#')):
            sid,cat,label,cwe=map(str.strip,row[:4]); official[sid]=(int(cwe),int(label.lower()=='true'))
    old=read(D/'previous_manifest.csv'); old_ids={r['source_ref'] for r in old}
    old_raw=[local(f'{T.TARGET}/{sid}.java').read_bytes() for sid in old_ids]
    old_hash={sha(b) for b in old_raw}; old_fam={T.fingerprint(b) for b in old_raw}
    deps=json.loads((ROOT/'config/dependencies.json').read_text(encoding='utf-8-sig'))
    metadata=json.loads((D/'review/selection_metadata.json').read_text(encoding='utf-8-sig'))
    if metadata['inventory_sha256']!=sha((D/'selection_log.csv').read_bytes()): raise SystemExit('Inventory changed')
    counts=Counter(); fam=set(); ids=set(); items=[]
    for r in review:
        sid=r['source_id']; q=queue[sid]; p=proposals[r['review_id']]
        if any(r[k]!=p[k] for k in ('source_id','cwe','proposed_split','rank','family_id')): raise ValueError('Review identity changed')
        cwe,label=official[sid]; split=r['proposed_split']; raw=local(q['target_file']).read_bytes()
        if (cwe,label)!=(int(q['cwe']),int(q['expected_label'])) or cwe!=int(r['cwe']) or split!=q['proposed_split'] or sha(raw)!=q['source_hash'] or T.fingerprint(raw)!=q['family_id'] or r['family_id']!=q['family_id']: raise ValueError('Case mismatch '+sid)
        if sid in old_ids or sha(raw) in old_hash or q['family_id'] in old_fam or sid in ids or q['family_id'] in fam: raise ValueError('Duplicate '+sid)
        ids.add(sid); fam.add(q['family_id']); counts[split,cwe,label]+=1
        rels=sorted(set(filter(None,r['confirmed_context'].split(';'))))
        if not set(filter(None,p['confirmed_context'].split(';'))) <= set(rels): raise ValueError('Required proposed context missing '+sid)
        context=[]
        for rel in rels:
            if 'testcode/' in rel or 'expectedresults' in rel or not rel.startswith('src/main/'): raise ValueError('Forbidden context '+rel)
            b=local(rel).read_bytes(); context.append((rel,b))
        items.append((r,q,cwe,label,raw,context))
    if counts!=Counter({(s,c,l):n for s,n in [('pilot',1),('main',10)] for c in (78,79,89) for l in (0,1)}): raise ValueError('Invalid strata')
    # Independent opaque ordering: do not encode stratum or label in identifiers.
    items.sort(key=lambda v:v[0]['source_id']); random.Random(20261131).shuffle(items)
    paths=[D/'manifest.csv',D/'ground_truth.csv',D/'cases',ROOT/'inputs/pilot',ROOT/'inputs/main']
    for p in paths:
        if p.exists() and (not p.is_dir() or any(p.iterdir())): raise SystemExit(f'Would overwrite {p}')
    manifest=[]; truth=[]; now=datetime.now(timezone.utc).isoformat()
    for i,(r,q,cwe,label,raw,context) in enumerate(items,1):
        cid=f'J{i:03d}'; split=r['proposed_split']; folder=D/'cases'/cid; folder.mkdir(parents=True)
        (folder/(r['source_id']+'.java')).write_bytes(raw)
        hashes={}; sections=[]
        for rel,b in context:
            dest=folder/'context'/rel; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(b); hashes[rel]=sha(b)
            text=b.decode('utf-8-sig'); sections.append({'file':rel,'content':redact(text) if rel.endswith('.java') else text})
        payload={'case_id':cid,'cwe':cwe,'environment':{'target_os':'Linux','java_target':deps['java_target'],'dependencies':deps['dependencies'],'runtime':deps['runtime']},'source':redact(raw.decode('utf-8-sig')),'context':sections}
        encoded=json.dumps(payload,ensure_ascii=False,indent=2).encode('utf-8'); dest=ROOT/'inputs'/split/(cid+'.json'); dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(encoded)
        manifest.append(dict(case_id=cid,review_id=r['review_id'],source_id=r['source_id'],split=split,cwe=cwe,family_id=q['family_id'],family_method='normalized_sha256',target_file=q['target_file'],commit=T.COMMIT,source_hash=sha(raw),context_hashes=json.dumps(hashes,sort_keys=True),input_hash=sha(encoded)))
        truth.append(dict(case_id=cid,cwe=cwe,label=label,official_reference='expectedresults-1.2.csv:'+r['source_id'],reviewer=args.reviewer,review_status='approved',reviewed_at=now))
    T.write_csv(D/'manifest.csv',manifest,list(manifest[0])); T.write_csv(D/'ground_truth.csv',truth,list(truth[0])); print('66 cases finalized:',dict(counts)); print('No experimental tools executed.')
if __name__=='__main__': main()
