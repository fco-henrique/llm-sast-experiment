"""Synthetic tests: no real benchmark scan or ground truth required."""
import importlib.util
from pathlib import Path
import unittest

script = Path(__file__).resolve().parents[1] / 'scripts' / '02_run_sast.py'
if not script.is_file():
    script = Path(__file__).with_name('02_run_sast.py')
spec = importlib.util.spec_from_file_location('sast_runner', script)
sast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sast)

BASE = r'C:\research\BenchmarkJava'
TARGET = 'src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java'
OTHER = TARGET.replace('00001', '00002')
CASES = [dict(case_id='S001', split='pilot', cwe='89', target_file=TARGET)]
SG = {('sql.rule', 89): '', ('xss.rule', 79): ''}
CQ = {('java/sql', 89): 'high', ('java/concat', 89): 'medium', ('java/xss', 79): 'high'}


def sg_result(path=TARGET, rule='sql.rule'):
    return {'path':path, 'check_id':rule, 'start':{'line':12}}


def sg_data(results=None, scanned=None, errors=None, skipped=None):
    return {'results': results if results is not None else [], 'paths':{'scanned':scanned if scanned is not None else [TARGET]}, 'errors':errors or [], 'skipped_rules':skipped or []}


def loc(path=TARGET, index=None, base_id='%SRCROOT%'):
    a = {'uriBaseId':base_id}
    if path is not None:
        a['uri'] = path
    if index is not None:
        a['index'] = index
    return {'physicalLocation':{'artifactLocation':a, 'region':{'startLine':12}}}


def notification(path=TARGET, rid=sast.EXTRACTED, level='none'):
    return {'descriptor':{'id':rid}, 'level':level, 'locations':[loc(path)] if path else []}


def cq_result(rule='java/sql', path=TARGET):
    return {'ruleId':rule,'locations':[loc(path)]}


def sarif(results=None, notes=None, successful=True, rules=None):
    return {'version':'2.1.0', 'runs':[{'tool':{'driver':{'rules':[{'id':k} for k in (rules if rules is not None else [r for r,c in CQ])]}},
        'artifacts':[{'location':{'uri':TARGET,'uriBaseId':'%SRCROOT%'}}],
        'invocations':[{'executionSuccessful':successful, 'toolExecutionNotifications': notes if notes is not None else [notification()]}],
        'results':results or []}]}


class SastTests(unittest.TestCase):
    def test_codeql_release_version_trailing_period(self):
        self.assertTrue(sast.codeql_version_matches("CodeQL command-line toolchain release 2.27.6.\nCopyright (C) 2019-2026 GitHub, Inc.", "2.27.6"))

    def test_codeql_release_version_mismatch(self):
        for version in ("2.27.60", "2.27.6.1", "2.27.7", "2.27.6-beta"):
            self.assertFalse(sast.codeql_version_matches(f"CodeQL command-line toolchain release {version}.", "2.27.6"))

    def sg(self, data, **kwargs):
        return sast.classify(CASES,'semgrep',SG,sast.normalize_semgrep(data,BASE),**kwargs)

    def cq(self, data, **kwargs):
        return sast.classify(CASES,'codeql',CQ,sast.normalize_codeql(data,BASE,CQ),**kwargs)

    def test_semgrep_positive_and_duplicate_alerts_one_case(self):
        rows, detail = self.sg(sg_data([sg_result(),sg_result()]))
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['verdict'],'vulnerable')
        self.assertEqual(rows[0]['alert_count'],2)
        self.assertEqual(rows[0]['rule_ids'],'sql.rule')
        self.assertEqual(len(detail),2)

    def test_wrong_cwe_and_other_file_not_positive(self):
        rows, detail = self.sg(sg_data([sg_result(rule='xss.rule'),sg_result(path=OTHER)]))
        self.assertEqual(rows[0]['verdict'],'not_vulnerable')
        self.assertEqual(len(detail),1)
        self.assertEqual(detail[0]['mapped_to_target_cwe'],'false')

    def test_no_alert_covered(self):
        self.assertEqual(self.sg(sg_data())[0][0]['verdict'],'not_vulnerable')

    def test_no_alert_no_coverage(self):
        row=self.sg(sg_data(scanned=[]))[0][0]
        self.assertEqual((row['status'],row['verdict']),('missing_coverage','inconclusive'))

    def test_file_specific_semgrep_error(self):
        self.assertEqual(self.sg(sg_data(errors=[{'path':TARGET}]))[0][0]['status'],'file_diagnostic')
        self.assertEqual(self.sg(sg_data(errors=[{'path':OTHER}]))[0][0]['status'],'valid')

    def test_global_semgrep_error_or_skipped_rule(self):
        self.assertEqual(self.sg(sg_data(errors=[{'message':'unknown error'}]))[0][0]['status'],'diagnostic_failure')
        self.assertEqual(self.sg(sg_data(skipped=['sql.rule']))[0][0]['status'],'diagnostic_failure')

    def test_process_failure(self):
        self.assertEqual(self.sg(sg_data(),process_ok=False)[0][0]['verdict'],'inconclusive')

    def test_missing_scanned_field_fails(self):
        with self.assertRaises(ValueError):
            sast.normalize_semgrep({'results':[],'errors':[]},BASE)

    def test_codeql_high_precision_positive(self):
        row=self.cq(sarif([cq_result()]))[0][0]
        self.assertEqual((row['verdict'],row['verdict_without_medium']),('vulnerable','vulnerable'))

    def test_codeql_medium_sensitivity(self):
        row=self.cq(sarif([cq_result('java/concat')]))[0][0]
        self.assertEqual((row['verdict'],row['verdict_without_medium']),('vulnerable','not_vulnerable'))

    def test_codeql_without_alert_but_extracted(self):
        self.assertEqual(self.cq(sarif())[0][0]['verdict'],'not_vulnerable')

    def test_codeql_other_cwe(self):
        self.assertEqual(self.cq(sarif([cq_result('java/xss')]))[0][0]['verdict'],'not_vulnerable')

    def test_codeql_file_without_extraction_is_not_negative(self):
        row=self.cq(sarif(notes=[notification(OTHER)]))[0][0]
        self.assertEqual(row['status'],'missing_coverage')
        self.assertEqual(row['verdict_without_medium'],'inconclusive')

    def test_codeql_no_extraction_evidence(self):
        self.assertEqual(self.cq(sarif(notes=[]))[0][0]['status'],'diagnostic_failure')

    def test_codeql_extraction_error_even_if_covered(self):
        notes=[notification(),notification(TARGET,'java/diagnostics/extraction-errors','error')]
        self.assertEqual(self.cq(sarif(notes=notes))[0][0]['status'],'file_diagnostic')

    def test_codeql_global_warning_requires_review(self):
        notes=[notification(),notification(None,'java/diagnostic/unknown','warning')]
        self.assertEqual(self.cq(sarif(notes=notes))[0][0]['status'],'diagnostic_failure')

    def test_codeql_failed_invocation(self):
        self.assertEqual(self.cq(sarif(successful=False))[0][0]['status'],'diagnostic_failure')

    def test_codeql_missing_rule_descriptor(self):
        self.assertEqual(self.cq(sarif(rules=['java/sql']))[0][0]['status'],'diagnostic_failure')

    def test_codeql_primary_not_related_location(self):
        r=cq_result(path=OTHER);r['relatedLocations']=[loc()]
        self.assertEqual(self.cq(sarif([r]))[0][0]['verdict'],'not_vulnerable')

    def test_codeql_artifact_index(self):
        r=cq_result();r['locations']=[loc(None,0)]
        self.assertEqual(self.cq(sarif([r]))[0][0]['verdict'],'vulnerable')

    def test_suppression_kept_out_of_classification(self):
        r=cq_result();r['suppressions']=[{'status':'accepted'}]
        self.assertEqual(self.cq(sarif([r]))[0][0]['verdict'],'not_vulnerable')

    def test_windows_and_uri_paths(self):
        self.assertEqual(sast.relative_path(BASE+'\\'+TARGET.replace('/','\\'),BASE),TARGET)
        self.assertEqual(sast.relative_path('file:///C:/research/BenchmarkJava/'+TARGET,BASE),TARGET)
        self.assertIsNone(sast.relative_path('C:/other/'+TARGET,BASE))
        self.assertIsNone(sast.relative_path('../'+TARGET,BASE))
        self.assertNotEqual(sast.relative_path('nested/'+TARGET,BASE),TARGET)

    def test_unknown_uri_base_not_used(self):
        r=cq_result();r['locations']=[loc(base_id='%OTHER%')]
        self.assertEqual(self.cq(sarif([r]))[0][0]['status'],'diagnostic_failure')

if __name__ == '__main__':
    unittest.main(verbosity=2)
