"""Stage 3: preliminary inventory, without sampling or executing Java."""
import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / 'dataset/source/BenchmarkJava'
TARGET = 'src/main/java/org/owasp/benchmark/testcode'
COMMIT = '10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17'
CWES = {78, 79, 89}
CASE = re.compile(r'BenchmarkTest\d{5}')
# Keep literals as single tokens; ignore comments only outside literals.
TOKEN = re.compile(r'//[^\r\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][\w$]*|\d+|\s+|.', re.DOTALL)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(data):
    text = data.decode('utf-8-sig', errors='strict')
    tokens = []
    for match in TOKEN.finditer(text):
        t = match.group()
        if t.isspace() or t.startswith(('//', '/*')):
            continue
        # Normalize only the benchmark's generated case identifiers.
        tokens.append(CASE.sub('BenchmarkTestCASE', t))
    return sha(json.dumps(tokens, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))


def write_csv(path, rows, fields):
    with path.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def git(*args):
    return subprocess.check_output(['git', '-C', str(BASE), *args], text=True).strip()


def main():
    if git('rev-parse', 'HEAD') != COMMIT or git('status', '--porcelain'):
        raise SystemExit('Checkout incorreto ou alterado. Nenhum inventario gerado.')
    with (ROOT / 'dataset/previous_manifest.csv').open(encoding='utf-8-sig', newline='') as f:
        old = list(csv.DictReader(f))
    old_ids = {r['source_ref'] for r in old}
    if len(old) != 36 or len(old_ids) != 36 or any(r['commit'] != COMMIT for r in old):
        raise SystemExit('Manifesto anterior invalido.')
    old_exact, old_family = set(), set()
    for r in old:
        data = (BASE / TARGET / (r['source_ref'] + '.java')).read_bytes()
        old_exact.add(sha(data))
        old_family.add(fingerprint(data))
    rows = []
    seen = set()
    with (BASE / 'expectedresults-1.2.csv').open(encoding='utf-8-sig', newline='') as f:
        for row in csv.reader(line for line in f if line.strip() and not line.lstrip().startswith('#')):
            if len(row) < 4:
                raise SystemExit(f'Linha invalida: {row!r}')
            sid, category, label, cwe = [v.strip() for v in row[:4]]
            if int(cwe) not in CWES:
                continue
            if not CASE.fullmatch(sid) or sid in seen or label.lower() not in {'true','false'}:
                raise SystemExit(f'Registro invalido ou duplicado: {row!r}')
            seen.add(sid)
            rel = f'{TARGET}/{sid}.java'
            digest = family = ''
            reasons = []
            if sid in old_ids:
                reasons.append('previous_case')
            try:
                data = (BASE / rel).read_bytes()
                digest = sha(data)
                family = fingerprint(data)
                if not data.strip():
                    reasons.append('empty_source')
                if digest in old_exact and sid not in old_ids:
                    reasons.append('previous_exact_duplicate')
                if family in old_family and sid not in old_ids:
                    reasons.append('previous_normalized_family')
            except (OSError, UnicodeError):
                reasons.append('missing_or_unreadable_source')
            rows.append(dict(source_id=sid, cwe=int(cwe), expected_label=int(label.lower() == 'true'), target_file=rel, source_hash=digest, family_id=family, eligibility='excluded' if reasons else 'pending_context_review', reason=';'.join(reasons)))
    if not old_ids <= seen:
        raise SystemExit('Casos anteriores ausentes no gabarito.')
    rows.sort(key=lambda r: r['source_id'])
    fields = list(rows[0])
    write_csv(ROOT / 'dataset/selection_log.csv', rows, fields)
    write_csv(ROOT / 'dataset/excluded_cases.csv', [r for r in rows if r['eligibility']=='excluded'], fields)
    print('Total de candidatos nos CWEs:', len(rows))
    print('Casos anteriores:', len(old_ids))
    for cwe in sorted(CWES):
        for label in (0,1):
            group = [r for r in rows if r['cwe']==cwe and r['expected_label']==label]
            pending = [r for r in group if r['eligibility']=='pending_context_review']
            print(f'CWE {cwe} | label {label} | total {len(group)} | excluidos {len(group)-len(pending)} | restantes {len(pending)} | familias {len({r["family_id"] for r in pending})}')
    print('Motivos:', dict(Counter(reason for r in rows for reason in r['reason'].split(';') if reason)))
    print('Nenhum sorteio realizado. Contexto e elegibilidade ainda pendentes.')


if __name__ == '__main__':
    main()
