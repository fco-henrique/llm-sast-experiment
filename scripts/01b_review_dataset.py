"""Generate a reproducible candidate queue and initial review bundle; no final sample."""
import csv
import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path
from importlib import import_module

triage = import_module('01_prepare_dataset')
ROOT, BASE = triage.ROOT, triage.BASE
DATA = ROOT / 'dataset'
OUT = DATA / 'review'
SEED = 20261129

def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def main():
    if triage.git('rev-parse', 'HEAD') != triage.COMMIT or triage.git('status', '--porcelain'):
        raise SystemExit('Checkout incorreto ou alterado.')
    config = json.loads((ROOT/'config/experiment.json').read_text(encoding='utf-8-sig'))
    if config['dataset']['selection_seed'] != SEED:
        raise SystemExit('Semente divergente.')
    if OUT.exists():
        raise SystemExit('dataset/review ja existe; preserve os registros antes de nova execucao.')
    rows = read_csv(DATA/'selection_log.csv')
    pending = [r for r in rows if r['eligibility']=='pending_context_review']
    if len(rows)!=1210 or len(pending)!=1174 or len({r['source_id'] for r in rows})!=len(rows):
        raise SystemExit('Inventario inesperado; revisar antes de sortear.')
    paths = [BASE / line.strip().replace('\\','/') for line in (DATA/'context_inventory.txt').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    if any(not p.is_file() or not p.resolve().is_relative_to(BASE.resolve()) for p in paths):
        raise SystemExit('Inventario de contexto invalido.')
    rng = random.Random(SEED)
    queue, initial, used = [], [], set()
    for cwe in (78,79,89):
        for label in ('0','1'):
            group = sorted((r for r in pending if int(r['cwe'])==cwe and r['expected_label']==label),key=lambda r:r['source_id'])
            rng.shuffle(group)
            n=0
            for rank,r in enumerate(group,1):
                row = dict(r, rank=rank, proposed_split='', review_status='reserve')
                if n<11 and r['family_id'] not in used:
                    used.add(r['family_id']); n+=1
                    row.update(proposed_split='pilot' if n==1 else 'main',review_status='pending')
                    initial.append(row)
                queue.append(row)
            if n!=11:
                raise SystemExit('Familias insuficientes.')
    OUT.mkdir()
    triage.write_csv(OUT/'candidate_queue.csv',queue,list(queue[0]))
    reviews=[]
    for i,r in enumerate(initial,1):
        source=BASE/r['target_file']; raw=source.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=r['source_hash']:
            raise SystemExit(f'Hash divergente: {source}')
        text=raw.decode('utf-8-sig')
        selected=set()
        # Suggestions only: reviewer must inspect transitive and dynamic dependencies.
        def inspect(t):
            for p in paths:
                if p.suffix=='.java':
                    hit=re.search(r'\b'+re.escape(p.stem)+r'\b',t)
                else:
                    hit=p.name in t
                if hit: selected.add(p)
        inspect(text)
        if any(s in text for s in ('insecureCmd','ThingFactory','ThingInterface','Thing1','Thing2')):
            selected.update(p for p in paths if (('insecureCmd' in text and p.name in ('insecureCmd.sh','insecureCmd.bat')) or (any(s in text for s in ('ThingFactory','ThingInterface','Thing1','Thing2')) and p.name in ('ThingFactory.java','ThingInterface.java','Thing1.java','Thing2.java','thing.properties'))))
        previous=set()
        while previous!=selected:
            previous=set(selected)
            for p in previous: inspect(p.read_text(encoding='utf-8-sig',errors='strict'))
        rid=f'R{i:03d}'
        folder=OUT/'cases'/rid; folder.mkdir(parents=True)
        (folder/source.name).write_bytes(raw)
        rels=[]
        for p in sorted(selected):
            rel=p.relative_to(BASE); dest=folder/'context'/rel; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(p.read_bytes()); rels.append(rel.as_posix())
        reviews.append(dict(review_id=rid,source_id=r['source_id'],cwe=r['cwe'],proposed_split=r['proposed_split'],rank=r['rank'],family_id=r['family_id'],suggested_context=';'.join(rels),decision='pending',confirmed_context='',reason=''))
    triage.write_csv(OUT/'review.csv',reviews,list(reviews[0]))
    (OUT/'selection_metadata.json').write_text(json.dumps({'seed':SEED,'algorithm':'Python random.Random shuffle; CWE ascending, label 0 then 1; source_id sorted before shuffle; globally unique normalized family for initial shortlist','python':__import__('sys').version,'inventory_sha256':triage.sha((DATA/'selection_log.csv').read_bytes()),'commit':triage.COMMIT},indent=2),encoding='utf-8')
    print('Fila de candidatos:',len(queue),'| Revisao inicial:',len(reviews))
    print(dict(Counter((r['cwe'],r['proposed_split']) for r in reviews)))
    print('Nenhuma amostra final ou entrada LLM gerada. Revisao manual obrigatoria.')

if __name__=='__main__': main()