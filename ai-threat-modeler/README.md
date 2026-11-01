# AI ThreatLens — Local OWASP LLM Top 10 + NIST AI RMF Review

A local Streamlit application for **evidence-led static review** of AI/LLM application repositories and supporting documentation. It provides two separate dashboards:

1. **OWASP Threat Model** — all ten OWASP Top 10 for LLM Applications 2025 categories, line-level indicators, evidence-linked attack paths, inferred architecture components, threat actors, assets, trust boundaries, and mitigation guidance.
2. **NIST AI RMF 1.0** — all 72 Core subcategories across GOVERN, MAP, MEASURE, and MANAGE, with evidence-signal states and reviewer-editable assessment notes.

It also includes multi-file upload, ZIP ingestion, reset/clear, an 11-area TEVV starter plan, and CSV/JSON/Markdown/ZIP exports.

## Quick start (Windows)

1. Install Python 3.10 or newer.
2. Extract this ZIP to a folder.
3. Open PowerShell in that folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL shown by Streamlit (normally `http://localhost:8501`).

You can also double-click `run_windows.bat` after Python is installed.

## Quick start (macOS / Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Or run `./run_unix.sh`.

## How to use

1. Open **Upload & Analyze**.
2. Upload one or more source files, documents, or a repository ZIP. Useful inputs include `.py`, `.js`, `.ts`, `.java`, `.go`, `.json`, `.yaml`, `.toml`, `.tf`, `.sql`, `requirements.txt`, lockfiles, prompt templates, `.pdf`, `.docx`, `.pptx`, and `.xlsx`.
3. Optionally add the application's purpose, user groups, data types, connected systems, and impact context. This improves MAP/context mapping.
4. Click **Analyze uploaded files**.
5. Review **OWASP Threat Model** and **NIST AI RMF** as separate pages.
6. Use **Evidence & Export** to download findings, the NIST TEVV test-plan CSV, full JSON, Markdown, and the evidence ZIP bundle.
7. Use **Reset workspace** to clear session-held analysis and uploaded file widget state. Uploading a new set replaces the next analysis input.

## What the analyzer does

- Reads code and supported document text; hashes each readable file.
- Never imports or executes uploaded code.
- Applies transparent regular-expression / context heuristics, then maps indicators to OWASP LLM Top 10 categories and related NIST AI RMF subcategories.
- Redacts secret-like values from evidence excerpts.
- Infers likely application components, actors, assets, and trust boundaries from keywords and file paths.
- Produces representative attack paths anchored to specific finding evidence.
- Maps the complete NIST AI RMF 1.0 Core structure (72 subcategories) to matching text signals. The reviewer can update assessment states and notes before exporting.
- Provides an 11-area TEVV starter plan covering prompt injection, disclosure, RAG/poisoning, output handling, agent authority, factuality, safety, fairness/accessibility, resource abuse, supply chain, and incident response.

## Important limitations

This is **not** a substitute for a professional security assessment, penetration test, AI red-team exercise, privacy/legal review, model evaluation, or NIST conformity assessment. It is a static evidence assistant.

- A finding is an indicator, not proof of exploitability. Validate the actual data flow, reachability, identity context, and runtime controls.
- No finding does not prove security or compliance. The application, cloud environment, provider settings, runtime behaviour, and organizational practices may not be present in uploaded files.
- Static analysis cannot prove model hallucination rates, bias, safety, privacy-preserving behaviour, human oversight in practice, incident readiness, supplier due diligence, or stakeholder engagement.
- The scanner does not call external model APIs, search vulnerability databases, inspect cloud accounts, execute dynamic tests, or inspect model weights.
- ZIP ingestion ignores common dependency/build/cache directories and applies conservative file-count and size limits. Binary model weights and encrypted files are not semantically inspected.
- Uploaded contents remain in the local Streamlit process memory for the session. Do not expose the local app to an untrusted network; follow your organization's data-handling policy.

## Risk scoring

Each detected indicator receives a heuristic score: **likelihood (1–5) × impact (1–5)**. This is triage guidance, not a calibrated probability. Severity and confidence are separate: for example, a high-impact concern can still have low confidence where only a weak signal is visible.

## NIST status interpretation

- **Evidence signal found:** multiple relevant terms were located; a reviewer must verify substantive evidence and operational effectiveness.
- **Partial signal found:** only a limited number of terms were located.
- **Not evidenced in uploaded files:** no corresponding text signal was found. This does not mean the organization lacks that practice.
- **Validated by reviewer / Not applicable:** user-editable states for documented human assessment.

NIST AI RMF 1.0 is risk-based and contextual. Its Core outcomes are not a rigid ordered checklist. The supplied AI RMF 1.0 reference and its 72 subcategories are used here as the baseline.

## Framework sources and attribution

- **OWASP:** OWASP GenAI Security Project, *OWASP Top 10 for LLM Applications 2025*. Official overview and individual risk entries are linked in the app and in `frameworks/owasp_llm_top10_2025.json`. OWASP content is licensed **CC BY-SA 4.0**. The risk summaries and mitigation descriptions are paraphrased; implementation-specific analysis and code are additional contributions. License: https://creativecommons.org/licenses/by-sa/4.0/legalcode
- **NIST:** NIST, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, NIST AI 100-1, January 2023, https://doi.org/10.6028/NIST.AI.100-1. Subcategory outcomes are concise paraphrases of the supplied NIST PDF's Core Tables 1–4.
- Current NIST AI RMF companion Playbook: https://airc.nist.gov/airmf-resources/playbook/ . NIST describes Playbook suggestions as voluntary and customizable, not a rigid checklist.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
ai-threat-modeler/
  app.py
  analyzer.py
  requirements.txt
  README.md
  LICENSES.md
  run_windows.bat
  run_unix.sh
  frameworks/
    owasp_llm_top10_2025.json
    nist_ai_rmf_1_0.json
  sample_project/
    demo_app.py
    requirements.txt
    README.md
  tests/
    test_analyzer.py
```
