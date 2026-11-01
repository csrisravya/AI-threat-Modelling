import unittest
from analyzer import analyze_project, ingest_uploads, findings_csv, analysis_markdown, evidence_bundle, OWASP, NIST_CONTROLS

class AnalyzerTests(unittest.TestCase):
    def test_framework_coverage(self):
        self.assertEqual(len(OWASP),10)
        self.assertEqual(len(NIST_CONTROLS),72)

    def test_demo_finds_expected_categories_and_redacts_secret(self):
        source='''import subprocess\nfrom openai import OpenAI\nclient=OpenAI(api_key="sk-demo-secret-value-12345")\nSYSTEM_PROMPT="You are assistant"\ndef go(user_input):\n prompt=f"{SYSTEM_PROMPT} {user_input}"\n subprocess.run(prompt, shell=True)\n logging.info("prompt=%s", prompt)\n'''
        a=analyze_project([('app.py',source.encode())])
        ids={x['owasp_id'] for x in a['findings']}
        self.assertIn('LLM02:2025',ids)
        self.assertIn('LLM01:2025',ids)
        self.assertIn('LLM05:2025',ids)
        self.assertTrue(all('sk-demo-secret-value' not in x['evidence'] for x in a['findings']))

    def test_zip_path_traversal_is_ignored(self):
        import io, zipfile
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:
            z.writestr('../escape.py','print("bad")')
            z.writestr('safe/app.py','print("ok")')
        files,notes=ingest_uploads([('project.zip',b.getvalue())])
        self.assertEqual([f['path'] for f in files],['project/safe/app.py'])
        self.assertTrue(any('unsafe archive path' in n.lower() for n in notes))

    def test_env_file_scanned_and_tevv_plan_present(self):
        from analyzer import TEVV_PLAN
        files, notes = ingest_uploads([('.env', b'API_KEY="demo-secret-key-123456789"')])
        self.assertEqual(len(files), 1)
        self.assertEqual(len(TEVV_PLAN), 11)

    def test_exports(self):
        a=analyze_project([('README.md',b'An ordinary project description.')])
        self.assertIn('finding_id',findings_csv(a))
        self.assertIn('OWASP LLM Top 10 coverage',analysis_markdown(a))
        import io, zipfile
        with zipfile.ZipFile(io.BytesIO(evidence_bundle(a))) as z:
            self.assertIn('report/nist_tevv_test_plan.csv', z.namelist())

if __name__=='__main__': unittest.main()
