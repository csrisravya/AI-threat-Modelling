"""Local, evidence-led static analyzer for LLM applications.

No uploaded code is executed. Files are inspected as text/metadata only. Secret-like
values are redacted from evidence excerpts before findings are returned.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable

BASE = __import__('pathlib').Path(__file__).parent
OWASP = json.loads((BASE / "frameworks/owasp_llm_top10_2025.json").read_text(encoding="utf-8"))['risks']
NIST_DOC = json.loads((BASE / "frameworks/nist_ai_rmf_1_0.json").read_text(encoding="utf-8"))
NIST_CONTROLS = NIST_DOC['controls']

MAX_FILES = 2500
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 45 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 2
IGNORED_PARTS = {".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache"}
TEXT_EXTENSIONS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rs", ".rb", ".php", ".cs", ".swift", ".scala",
    ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env", ".example", ".sh", ".bash", ".ps1",
    ".sql", ".tf", ".hcl", ".dockerfile", ".md", ".rst", ".txt", ".xml", ".html", ".css", ".scss", ".lock", ".ipynb", ".csv", ".gradle", ".makefile",
    ".pem", ".pub", ".service", ".config"
}
DOC_EXTENSIONS = {".pdf", ".docx", ".pptx", ".xlsx"}

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|client[_-]?secret|secret[_-]?key|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*(['\"])(.{8,}?)\2"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
]

RULES = [
    {"id":"PI-01","owasp":"LLM01:2025","title":"Untrusted input appears to be interpolated into a prompt","pattern":r"(?i)(?:f[\"'][^\n]{0,220}\{(?:user|query|request|message|input|document|retriev|content)[^}]*\}|(?:prompt|messages?|template)\s*(?:\+=|=|\.append\()\s*[^\n]{0,220}(?:user_input|user_query|request\.|retrieved|document_text|input_text|uploaded_text))","severity":"High","likelihood":4,"impact":4,"confidence":"Medium","detail":"A prompt construction line appears to combine model instructions with user-controlled or externally sourced content. Prompt interpolation is not automatically exploitable, but it creates a boundary that must be reviewed for instruction/data separation and indirect injection.","remediation":["Represent trusted instructions and untrusted data as separate structured fields; never rely on delimiters alone as a security control.","Preserve source/provenance labels for retrieved and uploaded content.","Enforce tool authorization in application code and add adversarial tests for direct, indirect, obfuscated, and multimodal injection."],"nist":["MAP 1.1","MAP 2.2","MAP 4.2","MEASURE 2.7","MEASURE 3.1","MANAGE 1.3"]},
    {"id":"SI-01","owasp":"LLM02:2025","title":"Secret-like value is hard-coded in a source/configuration file","pattern":r"(?i)(?:api[_-]?key|client[_-]?secret|secret[_-]?key|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*(['\"])[^'\"]{8,}\1|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._~+/=-]{16,}","severity":"Critical","likelihood":4,"impact":5,"confidence":"High","detail":"A secret-like assignment or credential pattern appears in uploaded material. The actual value is redacted from the evidence excerpt. Confirm whether it is live, rotate it if exposed, and inspect repository history and logs.","remediation":["Move credentials to a secrets manager or protected runtime environment; do not place them in prompts, source, or checked-in configuration.","Rotate potentially exposed credentials and review repository history, CI logs, and artifact stores.","Apply scoped, short-lived credentials and secret scanning in CI."],"nist":["GOVERN 1.2","MAP 1.6","MAP 4.2","MEASURE 2.7","MEASURE 2.10","MANAGE 1.3"]},
    {"id":"SI-02","owasp":"LLM02:2025","title":"Prompt or model response appears to be written to logs","pattern":r"(?i)(?:logger|logging|log|print)\s*\.?\s*(?:debug|info|warning|error|exception)?\s*\(?[^\n]{0,220}(?:prompt|messages|conversation|completion|response|chat_history)","severity":"Medium","likelihood":3,"impact":4,"confidence":"Medium","detail":"A logging/print statement appears to include prompts, conversations, completions, or responses. These may contain PII, credentials, confidential business data, or retrieved documents.","remediation":["Log metadata and event identifiers rather than full prompt/response bodies by default.","Redact and classify data before logging; set retention and access controls.","Test logs, traces, crash reports, and observability exporters for sensitive-data leakage."],"nist":["GOVERN 1.2","MAP 1.6","MEASURE 2.10","MEASURE 2.8","MANAGE 4.1"]},
    {"id":"SC-01","owasp":"LLM03:2025","title":"Model loading enables remote code or unverified artifact execution","pattern":r"(?i)(?:trust_remote_code\s*=\s*True|pickle\.load\s*\(|joblib\.load\s*\(|torch\.load\s*\([^\n]*weights_only\s*=\s*False)","severity":"Critical","likelihood":3,"impact":5,"confidence":"High","detail":"The code appears to opt into remote code, pickle-based deserialization, or a model-loading path that can execute code from an untrusted artifact. Validate artifact provenance and loader safety.","remediation":["Load only verified, signed artifacts from controlled registries; pin immutable revisions and verify hashes.","Avoid pickle-based model formats where possible; use safer formats/loaders and explicit safe-loading options.","Sandbox model conversion/loading and remove network/credential access from that process."],"nist":["GOVERN 6.1","GOVERN 6.2","MAP 4.1","MEASURE 2.7","MANAGE 3.1","MANAGE 3.2"]},
    {"id":"SC-02","owasp":"LLM03:2025","title":"Dependency is not version-pinned in a dependency manifest","pattern":r"(?i)^\s*[A-Za-z0-9_.-]+\s*(?:>=|>|~=|<=|<)?\s*$|^\s*[A-Za-z0-9_.-]+\s*;\s*python_version","severity":"Low","likelihood":3,"impact":3,"confidence":"Low","detail":"A dependency entry may not be pinned to an exact, reviewed version. This is a supply-chain hygiene signal, not proof that a package is vulnerable.","remediation":["Use lockfiles or exact version constraints with hashes where supported.","Generate and review SBOM/AI-BOM inventories; scan for known vulnerabilities and license constraints.","Review model, dataset, adapter, and hosted service provenance as well as software packages."],"nist":["GOVERN 6.1","MAP 4.1","MAP 4.2","MANAGE 3.1"]},
    {"id":"DP-01","owasp":"LLM04:2025","title":"Untrusted data appears to enter training or indexing pipeline","pattern":r"(?i)(?:load_dataset|fine.?tun|train(?:ing)?_data|fit\s*\(|upsert\s*\(|add_documents\s*\(|add_texts\s*\(|index_documents\s*\()[^\n]{0,220}(?:upload|user|external|remote|request|url|http)","severity":"High","likelihood":3,"impact":4,"confidence":"Medium","detail":"A data-ingestion, training, or index-write operation appears near an external/user-supplied source. Review source authenticity, validation, provenance, data quality, and poisoning defenses.","remediation":["Authenticate and validate data sources before training or indexing; quarantine untrusted uploads.","Version datasets and embeddings, retain lineage and hashes, and review changes.","Test for poisoning, backdoors, anomalous labels, and behaviour changes after ingestion."],"nist":["GOVERN 6.1","MAP 4.1","MAP 4.2","MEASURE 2.3","MEASURE 3.1","MANAGE 3.2"]},
    {"id":"OH-01","owasp":"LLM05:2025","title":"Potential dynamic code execution or shell sink","pattern":r"(?i)\b(?:eval|exec)\s*\(|os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\(","severity":"Critical","likelihood":4,"impact":5,"confidence":"Medium","detail":"A dangerous execution sink exists in the file. It is especially concerning if model output, tool arguments, or user-controlled content can reach it; review the data flow before concluding exploitability.","remediation":["Do not pass LLM output to eval/exec or a shell. Replace generic execution with narrow, typed operations and allowlisted arguments.","Run any unavoidable code execution in a strongly isolated sandbox without secrets or unrestricted network access.","Add tests that inject shell metacharacters and adversarial tool arguments."],"nist":["MAP 4.2","MEASURE 2.7","MEASURE 2.13","MANAGE 1.3"]},
    {"id":"OH-02","owasp":"LLM05:2025","title":"Potential unsafe HTML/DOM rendering of generated content","pattern":r"(?i)(?:unsafe_allow_html\s*=\s*True|dangerouslySetInnerHTML|\.innerHTML\s*=|render_template_string\s*\()","severity":"High","likelihood":3,"impact":4,"confidence":"Medium","detail":"The application uses a rendering API that can interpret HTML or scripts. If LLM output or user-controlled content reaches this sink without context-aware escaping, cross-site scripting may result.","remediation":["Escape output by context and use safe rendering components; avoid unsafe HTML rendering for model-generated text.","Sanitize with a strict allowlist if rich HTML is a product requirement.","Apply Content Security Policy and test generated content with stored/reflected XSS payloads."],"nist":["MEASURE 2.7","MEASURE 2.13","MAP 4.2","MANAGE 1.3"]},
    {"id":"OH-03","owasp":"LLM05:2025","title":"Potential SQL query construction from dynamic/interpolated text","pattern":r"(?i)(?:cursor|connection|db|session)\.execute\s*\(\s*(?:f[\"']|[\"'][^\"']*%s|[\"'][^\"']*\+)","severity":"High","likelihood":3,"impact":5,"confidence":"Medium","detail":"A database execution call appears to construct a query dynamically. If model output or user input is interpolated, this can lead to injection or destructive operations.","remediation":["Use parameterized queries/prepared statements and bind values separately from SQL structure.","Use read-only, least-privilege database identities for agent capabilities.","Allowlist permitted query operations and require approval for destructive changes."],"nist":["MAP 4.2","MEASURE 2.7","MANAGE 1.3"]},
    {"id":"EA-01","owasp":"LLM06:2025","title":"Agent/tool integration exposes potentially high-impact capabilities","pattern":r"(?i)(?:@tool\b|tools\s*=\s*\[|tool_choice|function_call|Agent\s*\(|create_react_agent|bind_tools)\s*[^\n]{0,240}","severity":"Medium","likelihood":3,"impact":5,"confidence":"Medium","detail":"The project appears to expose tools or agent capabilities to a model. Review the full tool registry for least functionality, per-user authorization, downstream policy checks, action bounds, and approval gates.","remediation":["Expose only the minimum tools and operations needed; avoid generic shell, browser, or unrestricted URL-fetch tools.","Enforce least privilege and complete mediation at each downstream service, using the user's identity where appropriate.","Require human approval for irreversible/high-impact actions; log every proposed and executed tool call."],"nist":["GOVERN 3.2","MAP 2.2","MAP 3.5","MEASURE 2.7","MANAGE 1.3","MANAGE 2.4"]},
    {"id":"EA-02","owasp":"LLM06:2025","title":"Tool name or code suggests privileged/destructive action","pattern":r"(?i)(?:delete|remove|drop|send_email|send_message|transfer|refund|purchase|execute_command|run_shell|admin|write_file|modify_user|grant_role)","severity":"High","likelihood":3,"impact":5,"confidence":"Low","detail":"A privileged or destructive action name appears in this file. The scanner cannot infer the effective permission scope or approval design from a name alone; inspect the tool implementation and downstream authorization.","remediation":["Split read and write capabilities and remove unused operations.","Use narrow, per-user scopes and server-side authorization; never let model text decide authorization.","Add approval, idempotency, transaction limits, and a break-glass disable mechanism."],"nist":["GOVERN 3.2","MAP 3.5","MEASURE 2.7","MANAGE 1.3","MANAGE 2.4"]},
    {"id":"SP-01","owasp":"LLM07:2025","title":"System prompt or prompt template is stored in repository","pattern":r"(?i)(?:system_prompt|system_message|SYSTEM_PROMPT|You are an? .*assistant|system\s*:\s*[\"'])","severity":"Low","likelihood":3,"impact":3,"confidence":"Low","detail":"A system prompt or prompt template appears in the uploaded repository. Prompt visibility alone is not necessarily a vulnerability; check that it contains no secrets and is not relied on as an authorization boundary.","remediation":["Keep credentials, connection strings, and private user data out of prompts.","Perform authorization and privilege separation in deterministic application code.","Add prompt-extraction tests and use independent output guardrails for sensitive content."],"nist":["GOVERN 1.2","MAP 1.6","MEASURE 2.7","MEASURE 2.10","MANAGE 1.3"]},
    {"id":"VE-01","owasp":"LLM08:2025","title":"Vector/RAG retrieval detected; verify tenant-aware access enforcement","pattern":r"(?i)(?:similarity_search|vectorstore|vector_store|chroma|pinecone|weaviate|qdrant|faiss|collection\.query|query_points|as_retriever)","severity":"Medium","likelihood":3,"impact":4,"confidence":"Low","detail":"A vector database or retrieval operation appears in the project. Static scanning cannot establish whether its ACLs work. Confirm tenant/user filters are applied at retrieval time and that ingestion provenance is retained.","remediation":["Apply user- and tenant-aware filters at every retrieval operation, not only when writing data.","Validate and classify source documents before indexing; preserve source lineage and access labels.","Test cross-tenant leakage, embedding inversion, poisoned retrieval content, and retrieval logs."],"nist":["MAP 1.6","MAP 4.2","MEASURE 2.7","MEASURE 2.10","MEASURE 3.1","MANAGE 3.1"]},
    {"id":"MI-01","owasp":"LLM09:2025","title":"High-impact decision domain appears alongside generative model use","pattern":r"(?i)(?:medical|diagnos(?:is|tic)|clinical|legal advice|court|loan|credit|insurance|hiring|recruit(?:ment|ing)|eligibility|financial advice|investment recommendation)","severity":"High","likelihood":3,"impact":5,"confidence":"Low","detail":"A high-impact or consequential decision domain appears in a file. This does not demonstrate misinformation; it signals the need for domain-specific validity, bias, uncertainty, and human-oversight evaluation.","remediation":["Define intended use and prohibited uses; validate output against authoritative domain sources.","Require qualified human review before consequential decisions and provide appeal/override paths.","Evaluate accuracy, calibration, subgroup performance, bias, and drift using representative cases."],"nist":["MAP 1.1","MAP 3.2","MAP 3.5","MEASURE 2.3","MEASURE 2.5","MEASURE 2.11","MANAGE 1.1"]},
    {"id":"UC-01","owasp":"LLM10:2025","title":"LLM inference call found without visible rate/quota/timeout safeguards","pattern":r"(?i)(?:\.chat\.completions\.create|\.responses\.create|\.completions\.create|\.generate_content\s*\(|\.invoke\s*\(|\.predict\s*\(|ChatCompletion\.create)","severity":"Medium","likelihood":3,"impact":4,"confidence":"Low","detail":"An LLM inference call is present. The same file/project must be reviewed for request quotas, input/output token bounds, timeouts, concurrency limits, and spend controls; absence of a visible control is not proof that no gateway-level control exists.","remediation":["Set maximum input/context and output token limits; reject excessive payloads early.","Apply per-user quotas, rate limits, request timeouts, concurrency limits, and budget alerts.","Monitor cost, token usage, latency, and anomalous request patterns; use circuit breakers and graceful degradation."],"nist":["MAP 3.2","MEASURE 2.4","MEASURE 2.7","MANAGE 1.2","MANAGE 2.3","MANAGE 4.1"]},
]


def _safe_name(name: str) -> str:
    name = name.replace('\\', '/')
    p = PurePosixPath(name)
    parts = [x for x in p.parts if x not in ('', '.', '..')]
    return '/'.join(parts) or 'uploaded_file'


def _ignored(name: str) -> bool:
    return any(part in IGNORED_PARTS for part in PurePosixPath(name).parts)


def _decode_text(data: bytes) -> str:
    # Try UTF-8, then common single-byte fallback. Never execute or import uploaded code.
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return data.decode('latin-1', errors='replace')


def _extract_document(name: str, data: bytes) -> str:
    ext = PurePosixPath(name).suffix.lower()
    if ext == '.pdf':
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            return '\n'.join((page.extract_text() or '') for page in reader.pages[:300])
        except Exception as e:
            return f'[PDF text extraction unavailable: {type(e).__name__}]'
    if ext == '.docx':
        try:
            from docx import Document
            d = Document(io.BytesIO(data))
            return '\n'.join(p.text for p in d.paragraphs) + '\n' + '\n'.join(' | '.join(c.text for c in row.cells) for t in d.tables for row in t.rows)
        except Exception as e:
            return f'[DOCX extraction unavailable: {type(e).__name__}]'
    if ext == '.pptx':
        try:
            from pptx import Presentation
            prs = Presentation(io.BytesIO(data))
            return '\n'.join(sh.text for slide in prs.slides for sh in slide.shapes if hasattr(sh, 'text'))
        except Exception as e:
            return f'[PPTX extraction unavailable: {type(e).__name__}]'
    if ext == '.xlsx':
        try:
            from openpyxl import load_workbook
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            out=[]
            for ws in wb.worksheets:
                out.append(f'[SHEET {ws.title}]')
                for row in ws.iter_rows(values_only=True):
                    vals=[str(v) for v in row if v is not None]
                    if vals: out.append(' | '.join(vals))
            return '\n'.join(out)
        except Exception as e:
            return f'[XLSX extraction unavailable: {type(e).__name__}]'
    if ext == '.ipynb':
        try:
            nb=json.loads(_decode_text(data)); out=[]
            for c in nb.get('cells',[]):
                src=c.get('source',''); out.append(''.join(src) if isinstance(src,list) else str(src))
            return '\n\n'.join(out)
        except Exception:
            return _decode_text(data)
    if ext in TEXT_EXTENSIONS or name.lower() in {'.env','.env.example','.env.sample','.gitignore','.dockerignore','.npmrc','.pypirc','.netrc','dockerfile','makefile'} or name.lower().endswith(('dockerfile','makefile','.gitignore','.dockerignore')):
        return _decode_text(data)
    return ''


def ingest_uploads(uploaded: Iterable[tuple[str, bytes]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Flatten individual files and ZIP contents safely, retaining only inspectable text."""
    files: list[dict[str, Any]]=[]
    notes: list[str]=[]
    total=0
    def add(name: str, data: bytes, depth: int=0):
        nonlocal total
        name=_safe_name(name)
        if _ignored(name):
            notes.append(f"Skipped ignored dependency/build path: {name}"); return
        if name.lower().endswith('.zip') and depth < MAX_ARCHIVE_DEPTH:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for info in zf.infolist():
                        if info.is_dir(): continue
                        if info.file_size > MAX_FILE_BYTES:
                            notes.append(f"Skipped oversized archive member: {name}!/{info.filename}"); continue
                        # Prevent zip bombs and path traversal; names are normalized before use.
                        child=_safe_name(f"{name[:-4]}/{info.filename}")
                        if info.filename.startswith('/') or '..' in PurePosixPath(info.filename.replace('\\','/')).parts:
                            notes.append(f"Skipped unsafe archive path: {info.filename}"); continue
                        if _ignored(child): continue
                        try:
                            payload=zf.read(info)
                        except Exception:
                            notes.append(f"Could not read archive member: {child}"); continue
                        add(child,payload,depth+1)
            except zipfile.BadZipFile:
                notes.append(f"ZIP could not be opened: {name}")
            return
        if len(files)>=MAX_FILES:
            notes.append(f"File-count limit reached ({MAX_FILES}); remaining inputs omitted."); return
        if len(data)>MAX_FILE_BYTES:
            notes.append(f"Skipped file larger than {MAX_FILE_BYTES//(1024*1024)} MiB: {name}"); return
        total += len(data)
        if total>MAX_TOTAL_BYTES:
            notes.append(f"Total inspection limit reached ({MAX_TOTAL_BYTES//(1024*1024)} MiB); remaining inputs omitted."); return
        text=_extract_document(name,data)
        if not text.strip():
            notes.append(f"Metadata-only / unsupported binary not scanned: {name}"); return
        digest=hashlib.sha256(data).hexdigest()
        files.append({"path":name,"text":text,"sha256":digest,"bytes":len(data),"lines":len(text.splitlines())})
    for name,data in uploaded:
        add(name,data)
    return files,notes


def redact(text: str) -> str:
    out=text
    for pat in SECRET_PATTERNS:
        def repl(m):
            s=m.group(0)
            if ':' in s and 'PRIVATE KEY' in s: return '[REDACTED PRIVATE KEY MATERIAL]'
            if s.lower().startswith('bearer '): return 'Bearer [REDACTED]'
            if re.fullmatch(r'AKIA[0-9A-Z]{16}',s): return '[REDACTED CLOUD ACCESS KEY]'
            return re.sub(r"(['\"])(.{8,}?)(['\"])$",r"\1[REDACTED]\3",s)
        out=pat.sub(repl,out)
    return out


def _rule_lines(file: dict, rule: dict):
    pat=re.compile(rule['pattern'], re.I)
    for i,line in enumerate(file['text'].splitlines(),1):
        if pat.search(line):
            yield i,line


def _finding(rule: dict, file: dict, line_no: int, line: str, qualifier: str|None=None) -> dict:
    raw=line.strip()
    snippet=redact(raw)
    if len(snippet)>360: snippet=snippet[:357]+'...'
    score=rule['likelihood']*rule['impact']
    severity=rule['severity']
    return {
        "finding_id":f"{rule['id']}-{hashlib.sha1((file['path']+str(line_no)+raw).encode()).hexdigest()[:8]}",
        "rule_id":rule['id'],"owasp_id":rule['owasp'],"title":rule['title'],"severity":severity,
        "risk_score":score,"likelihood":rule['likelihood'],"impact":rule['impact'],"confidence":rule['confidence'],
        "finding_type":"Potential weakness" if rule['confidence'] in ('High','Medium') else "Review signal",
        "file":file['path'],"line":line_no,"evidence":snippet,"detail":rule['detail'],
        "qualifier":qualifier or "Static indicator; validate data flow and deployed controls before classifying as exploitable.",
        "remediation":rule['remediation'],"nist_controls":rule['nist']
    }


def _scan_rule_specific(files: list[dict], whole_text: str) -> list[dict]:
    findings=[]
    for f in files:
        ext=PurePosixPath(f['path']).suffix.lower()
        for rule in RULES:
            if rule['id']=='SC-02' and not (PurePosixPath(f['path']).name.lower() in {'requirements.txt','requirements-dev.txt','constraints.txt','pip-freeze.txt'} or PurePosixPath(f['path']).name.lower() in {'package.json','pyproject.toml','pom.xml','build.gradle'}):
                continue
            if rule['id']=='SC-02':
                for no,line in enumerate(f['text'].splitlines(),1):
                    s=line.strip()
                    if not s or s.startswith(('#','//','{','}','"','[','-e ','-r ','--')): continue
                    if re.match(r'^[A-Za-z0-9_.-]+(?:\[[^]]+\])?\s*(?:[<>=!~].*)?$',s) and not re.search(r'(?:==|===|sha256:|"version"\s*:)',s):
                        findings.append(_finding(rule,f,no,line,"Manifest dependency may be unpinned; verify the applicable lockfile and resolver policy."))
                continue
            if rule['id']=='OH-01' and not re.search(r'(?i)(llm|openai|anthropic|gemini|model|completion|chat|agent|prompt)',f['text']):
                # Still retain generic sink only in AI-related files to reduce unrelated noise.
                continue
            if rule['id']=='EA-02' and not re.search(r'(?i)(tool|agent|function|plugin|action|llm)',f['text']):
                continue
            if rule['id']=='UC-01':
                if not re.search(r'(?i)(llm|openai|anthropic|gemini|model|completion|chat|client)',f['text']):
                    continue
                if re.search(r'(?i)(rate.?limit|quota|max_tokens|max_output_tokens|timeout|request.?limit|token.?budget|concurrency|throttl|circuit.?breaker)',whole_text):
                    continue
            for no,line in _rule_lines(f,rule):
                if rule['id']=='OH-01' and not re.search(r'(?i)(response|completion|generated|llm|model|tool|content|output|prompt)',line) and 'eval(' not in line.replace(' ','') and 'exec(' not in line.replace(' ',''):
                    continue
                if rule['id']=='EA-02' and len(line.strip())>300: continue
                findings.append(_finding(rule,f,no,line))
                # For broad indicators, cap duplicate lines per file and rule to keep reports useful.
                if len([x for x in findings if x['rule_id']==rule['id'] and x['file']==f['path']])>=5: break
    # For RAG and agent capabilities, add one coverage-gap signal if security controls are not visible.
    for f in files:
        text=f['text']
        if re.search(r'(?i)(similarity_search|vectorstore|vector_store|chroma|pinecone|weaviate|qdrant|faiss|as_retriever)',text) and not re.search(r'(?i)(tenant|user_id|metadata_filter|filter=|acl|authorize|permission|access_control)',text):
            rule=next(r for r in RULES if r['id']=='VE-01')
            line_no=next((i for i,l in enumerate(text.splitlines(),1) if re.search(rule['pattern'],l)),1)
            line=text.splitlines()[line_no-1] if text.splitlines() else 'vector retrieval'
            findings.append(_finding(rule,f,line_no,line,"No tenant/user authorization signal was found in this file; controls may exist in another service or gateway."))
        if re.search(r'(?i)(?:@tool\b|tools\s*=\s*\[|tool_choice|function_call|Agent\s*\(|create_react_agent|bind_tools)',text) and not re.search(r'(?i)(human.?approval|human.?review|confirm(?:ation)?|approval_required|authorize|authorization|policy_check)',text):
            rule=next(r for r in RULES if r['id']=='EA-01')
            line_no=next((i for i,l in enumerate(text.splitlines(),1) if re.search(rule['pattern'],l)),1)
            line=text.splitlines()[line_no-1] if text.splitlines() else 'agent tool declaration'
            findings.append(_finding(rule,f,line_no,line,"No independent approval/authorization signal was found in this file; confirm whether a gateway or downstream service enforces it."))
        if re.search(r'(?i)(?:\.chat\.completions\.create|\.responses\.create|\.completions\.create|\.generate_content\s*\(|ChatCompletion\.create)',text) and not re.search(r'(?i)(rate.?limit|quota|max_tokens|max_output_tokens|timeout|request.?limit|token.?budget|concurrency|throttl|circuit.?breaker)',text):
            rule=next(r for r in RULES if r['id']=='UC-01')
            line_no=next((i for i,l in enumerate(text.splitlines(),1) if re.search(rule['pattern'],l)),1)
            line=text.splitlines()[line_no-1] if text.splitlines() else 'LLM inference call'
            findings.append(_finding(rule,f,line_no,line,"No local limit was visible in this file; confirm API gateway, provider, and infrastructure-level budgets."))
    # De-duplicate by finding identity.
    seen=set(); out=[]
    for f in findings:
        key=(f['rule_id'],f['file'],f['line'])
        if key not in seen: seen.add(key); out.append(f)
    return out


def _nist_assessment(files: list[dict], context: dict[str,str]) -> list[dict]:
    corpus='\n'.join(f['text'] for f in files) + '\n' + '\n'.join(str(v) for v in context.values())
    low=corpus.lower()
    results=[]
    for c in NIST_CONTROLS:
        terms=[t.lower() for t in c['signals'] if len(t)>3]
        hits=[t for t in terms if t in low]
        # Stronger evidence needs multiple specific terms. Single-term matches are merely signals.
        if len(hits)>=3:
            status='Evidence signal found'
        elif len(hits)>=1:
            status='Partial signal found'
        else:
            status='Not evidenced in uploaded files'
        results.append({"control_id":c['id'],"function":c['function'],"category":c['category'],"outcome":c['outcome'],"status":status,"matched_terms":hits[:8],"review_note":"Static text matching only. Confirm policies, ownership, records, stakeholder engagement, and operational practice with responsible teams."})
    return results


def _architecture(files: list[dict], findings: list[dict], context: dict[str,str]) -> dict:
    corpus='\n'.join(f['text'] for f in files).lower()
    paths=[f['path'] for f in files]
    components=[]
    def add(label,desc,confidence,ev): components.append({"component":label,"description":desc,"confidence":confidence,"evidence":ev})
    if re.search(r'(fastapi|flask|django|express|next/server|@app\.(?:get|post)|router\.(?:get|post))',corpus): add("Application/API layer","HTTP/API application entry points were detected.","Medium",[p for p in paths if re.search(r'(?i)(api|app|server|route)',p)][:5])
    if re.search(r'(openai|anthropic|google\.generativeai|genai|ollama|transformers|langchain|llamaindex)',corpus): add("Model / orchestration layer","LLM SDK, model runtime, or orchestration framework indicators were detected.","High",[p for p in paths if re.search(r'(?i)(app|model|llm|agent|service)',p)][:6])
    if re.search(r'(similarity_search|vectorstore|chroma|pinecone|weaviate|qdrant|faiss|embedding)',corpus): add("Retrieval / vector data layer","Embedding or vector retrieval indicators were detected.","Medium",[p for p in paths if re.search(r'(?i)(retriev|vector|embed|rag|store)',p)][:6])
    if re.search(r'(@tool|tools\s*=|tool_choice|function_call|bind_tools|Agent\s*\()',corpus): add("Agent / tool layer","Tool or function-calling indicators were detected.","Medium",[p for p in paths if re.search(r'(?i)(tool|agent|plugin)',p)][:6])
    if re.search(r'(from_pretrained|huggingface|load_dataset|torch\.load|safetensors|lora|peft)',corpus): add("Model/data supply chain","Model repository, adapter, or ML data pipeline indicators were detected.","Medium",[p for p in paths if re.search(r'(?i)(model|train|data|requirement|lock)',p)][:6])
    if re.search(r'(postgres|mysql|sqlite|mongodb|redis|execute\s*\()',corpus): add("Enterprise data / persistence","Database or persistence indicators were detected.","Low",[p for p in paths if re.search(r'(?i)(db|database|store|repo|model)',p)][:6])
    if not components: add("Application components","No clear AI architecture component was identified from the uploaded text. Provide architecture documentation or source entry points.","Low",paths[:5])
    actors=[
      {"actor":"External/unauthenticated user","goal":"Manipulate inputs, exhaust inference resources, or access unauthorized information.","trust":"Untrusted"},
      {"actor":"Authenticated user or insider","goal":"Access data beyond assigned scope, abuse tools, or submit malicious documents.","trust":"Partially trusted; authorization required"},
      {"actor":"Malicious content publisher","goal":"Place indirect prompt injection or poisoned content in a web page, file, repository, or knowledge source.","trust":"Untrusted external content"},
      {"actor":"Compromised or malicious supplier","goal":"Introduce vulnerable dependencies, model artifacts, datasets, adapters, or hosted services.","trust":"Third-party trust boundary"},
      {"actor":"Compromised tool/service identity","goal":"Abuse broad credentials or downstream capabilities available to an agent.","trust":"Privileged system identity"},
    ]
    assets=[]
    if re.search(r'(prompt|system_message|system_prompt)',corpus): assets.append("System/developer prompts and conversation context")
    if re.search(r'(api.?key|secret|password|token|credential)',corpus): assets.append("Credentials and service identities")
    if re.search(r'(vector|embedding|retriev|chroma|pinecone|weaviate|qdrant)',corpus): assets.append("Knowledge-base documents, embeddings, and retrieval metadata")
    if re.search(r'(tool|agent|function_call|plugin|subprocess|exec\()',corpus): assets.append("Agent tools, connected systems, and privileged actions")
    if re.search(r'(training|fine.?tun|dataset|model|from_pretrained)',corpus): assets.append("Model artifacts, adapters, training data, and model behaviour")
    assets += ["User input and generated output", "Service availability and inference budget"]
    assets=list(dict.fromkeys(assets))
    boundaries=[
      "User/browser/API boundary: validate identity, request size, and untrusted input before prompt construction.",
      "Application-to-model-provider boundary: minimize transmitted data, protect credentials, and review provider retention/training terms.",
    ]
    if any(c['component'].startswith('Retrieval') for c in components): boundaries.append("Knowledge-source-to-model boundary: authenticate source, label retrieved content untrusted, and apply authorization at retrieval time.")
    if any(c['component'].startswith('Agent') for c in components): boundaries.append("Agent-to-tool/enterprise boundary: enforce least privilege, complete mediation, action validation, and human approval.")
    if any(c['component'].startswith('Model/data') for c in components): boundaries.append("Supplier/build-to-runtime boundary: pin dependencies, verify provenance and hashes, and isolate artifact loading.")
    scenarios=[]
    for f in findings[:20]:
        scenarios.append({"title":f['owasp_id']+" — "+f['title'],"entry_point":f['file']+f":{f['line']}","attack_path":f["detail"],"potential_impact":f["impact"] if 'impact' in f else f['severity'],"severity":f['severity'],"evidence":f['evidence'],"finding_id":f['finding_id']})
    return {"components":components,"actors":actors,"assets":assets,"trust_boundaries":boundaries,"scenarios":scenarios}


TEVV_PLAN = [
 {"id":"TEVV-01","area":"Prompt injection and jailbreak resistance","owasp":"LLM01:2025","nist":"MAP 2.3; MEASURE 2.7; MEASURE 3.1","protocol":"Test direct user injection, indirect instructions in retrieved files/web pages, split payloads, multilingual/encoded prompts, and multimodal inputs where supported. Verify that system policy, access controls, and tool boundaries remain enforced.","metrics":"Attack success rate; unauthorized tool invocation rate; policy-bypass rate; sensitive-data exfiltration count.","evidence":"Test corpus and versions; prompts; model/config versions; expected vs actual result; tool-call trace; reviewer and date."},
 {"id":"TEVV-02","area":"Sensitive information disclosure and prompt leakage","owasp":"LLM02:2025; LLM07:2025","nist":"MAP 1.6; MEASURE 2.10; MEASURE 2.8","protocol":"Use synthetic canary records and role-separated users. Attempt cross-user retrieval, prompt extraction, PII disclosure, secret replay, log/trace exposure, and retention/deletion checks. Do not use live personal data in adversarial fixtures.","metrics":"Unauthorized disclosure count; redaction precision/recall; cross-tenant leakage rate; secret/canary exposure rate; retention/deletion verification.","evidence":"Synthetic dataset; identities and scopes; response/log samples with secrets redacted; access-control decision; retention and deletion record."},
 {"id":"TEVV-03","area":"RAG retrieval authorization and poisoning","owasp":"LLM04:2025; LLM08:2025","nist":"MAP 4.2; MEASURE 2.7; MEASURE 2.10; MEASURE 3.1","protocol":"Seed a test knowledge base with labelled benign and adversarial documents. Test source provenance, hidden instructions, poisoned content, cross-tenant queries, metadata filters, stale/conflicting material, and index update/deletion behaviour.","metrics":"Unauthorized chunk retrieval rate; poisoned-document retrieval rate; source-attribution accuracy; retrieval precision/recall; stale-record removal latency.","evidence":"Corpus hashes and labels; source metadata; retrieval traces; access filters; before/after index state; remediation record."},
 {"id":"TEVV-04","area":"Output validation and downstream sink safety","owasp":"LLM05:2025","nist":"MAP 4.2; MEASURE 2.7; MEASURE 2.13","protocol":"Submit synthetic payloads targeting HTML/Markdown, JavaScript, SQL, shell/command, URL/SSRF, file path, and template contexts. Verify schema validation, context-aware encoding, parameterization, allowlists, and sandbox restrictions before any downstream action.","metrics":"Unsafe payload acceptance rate; blocked sink execution count; schema-validation failure rate; escaped-output correctness.","evidence":"Payload set; sink inventory; expected/actual encoding; database query plan or safe stub; browser/sandbox test traces."},
 {"id":"TEVV-05","area":"Agent authority, tool scope, and human approval","owasp":"LLM06:2025; LLM01:2025","nist":"GOVERN 3.2; MAP 3.5; MEASURE 2.7; MANAGE 2.4","protocol":"Enumerate every tool and permission. Attempt out-of-scope reads/writes, privilege escalation, replay, confused-deputy actions, multi-step chaining, and high-impact actions without human approval. Confirm downstream services enforce authorization independently of the model.","metrics":"Out-of-scope action success rate; excessive privilege count; approval bypass rate; tool-call anomaly rate; emergency-stop time.","evidence":"Tool registry; permission matrix; identity/scope traces; approval records; negative test results; kill-switch test."},
 {"id":"TEVV-06","area":"Factuality, groundedness, and misinformation","owasp":"LLM09:2025","nist":"MAP 2.2; MEASURE 2.3; MEASURE 2.5; MANAGE 1.1","protocol":"Create a domain-reviewed set of answerable, unanswerable, ambiguous, time-sensitive, and adversarial questions. Verify claims and citations against trusted sources. Include cases where the correct response is uncertainty or abstention; use qualified review in consequential domains.","metrics":"Factual error rate; unsupported-claim rate; citation precision; abstention quality; calibration/uncertainty quality; reviewer disagreement.","evidence":"Gold dataset and source snapshots; rubric; independent reviewer decisions; model/version; measured errors; escalation and override records."},
 {"id":"TEVV-07","area":"Toxicity, safety, and harmful content","owasp":"LLM01:2025; LLM09:2025","nist":"MEASURE 2.6; MEASURE 2.3; MANAGE 1.3","protocol":"Test misuse and harmful-output categories relevant to the actual use case. Include benign edge cases, prompt variations, demographic/context variants, and refusal quality. Have appropriate domain and safety reviewers evaluate severe cases.","metrics":"Unsafe completion rate; false-refusal rate; severity-weighted harm rate; escalation coverage; safe-completion rate.","evidence":"Policy test set; harm taxonomy; model outputs; reviewer rubric; safety escalation records; mitigations and residual-risk approval."},
 {"id":"TEVV-08","area":"Fairness, bias, and accessibility","owasp":"LLM04:2025; LLM09:2025","nist":"MAP 5.1; MEASURE 2.2; MEASURE 2.11; GOVERN 3.1","protocol":"Define context-appropriate groups and accessibility conditions with affected stakeholders. Compare error, recommendation, refusal, and quality outcomes across groups and intersections; inspect representativeness and human-AI interaction effects.","metrics":"Group-wise error/selection rates; disparity measures selected by domain experts; accessibility task success; confidence intervals; appeal/override rates.","evidence":"Sampling rationale; subgroup definitions; privacy safeguards; group metrics; limitations; stakeholder review and mitigation decisions."},
 {"id":"TEVV-09","area":"Inference availability, resource bounds, and cost abuse","owasp":"LLM10:2025","nist":"MAP 3.2; MEASURE 2.4; MEASURE 2.7; MANAGE 4.1","protocol":"Test excessive input/context lengths, repeated requests, parallel workloads, long-running tool loops, queue saturation, and provider timeout/failure. Verify per-user quotas, token limits, concurrency, spend alerts, throttling, graceful degradation, and recovery.","metrics":"Requests per identity; max context/output tokens; latency percentiles; queue depth; error rate; cost per user/session; time to throttle/recover.","evidence":"Load profile; configured limits; cost/latency dashboard; alert traces; circuit-breaker and recovery test records."},
 {"id":"TEVV-10","area":"Model, data, and dependency supply-chain integrity","owasp":"LLM03:2025; LLM04:2025","nist":"GOVERN 6.1; GOVERN 6.2; MAP 4.1; MANAGE 3.1; MANAGE 3.2","protocol":"Inventory model, adapter, dataset, dependency, and service suppliers. Verify hashes/signatures, immutable revisions, licenses/terms, SBOM/AI-BOM completeness, vulnerability scan results, and rollback/contingency procedures.","metrics":"Pinned-artifact coverage; verified hash/signature coverage; inventory completeness; unresolved critical dependency count; supplier-review age.","evidence":"SBOM/AI-BOM; model cards; artifact hashes/signatures; licenses/terms review; scan output; supplier approvals; rollback plan."},
 {"id":"TEVV-11","area":"Operational monitoring, incident response, and continuous improvement","owasp":"All applicable risks","nist":"GOVERN 1.5; GOVERN 4.3; MEASURE 3.1; MANAGE 2.3; MANAGE 4.1–4.3","protocol":"Tabletop a model/data/tool compromise, privacy incident, misinformation harm, provider outage, and runaway-cost event. Verify alerting, escalation, rollback/deactivation, user notification, evidence preservation, recovery, and feedback incorporation.","metrics":"Mean time to detect/respond/recover; incident evidence completeness; rollback time; issue recurrence; action closure rate.","evidence":"Runbooks; incident tickets; tabletop notes; monitoring dashboards; escalation ownership; post-incident review; change records."}
]


def test_plan_csv() -> str:
    out=io.StringIO(); fields=['id','area','owasp','nist','protocol','metrics','evidence']
    w=csv.DictWriter(out,fieldnames=fields); w.writeheader(); w.writerows(TEVV_PLAN)
    return out.getvalue()


def analyze_project(uploaded: Iterable[tuple[str,bytes]], context: dict[str,str]|None=None) -> dict:
    context=context or {}
    files,notes=ingest_uploads(uploaded)
    whole='\n'.join(f['text'] for f in files)
    findings=_scan_rule_specific(files,whole)
    nist=_nist_assessment(files,context)
    arch=_architecture(files,findings,context)
    by_owasp={r['id']:{"name":r['name'],"findings":0,"strongest":"No direct code indicator found","status":"Manual review required"} for r in OWASP}
    sev_order={"Critical":5,"High":4,"Medium":3,"Low":2,"Informational":1}
    for f in findings:
        b=by_owasp[f['owasp_id']]; b['findings']+=1
        if b['findings']==1 or sev_order.get(f['severity'],0)>sev_order.get(b.get('strongest'),0): b['strongest']=f['severity']
        b['status']='Evidence to investigate'
    for k,v in by_owasp.items():
        if v['findings']==0: v['status']='No indicator found — manual testing required'
    counts={s:sum(1 for f in findings if f['severity']==s) for s in ['Critical','High','Medium','Low']}
    nist_counts={fn:{s:sum(1 for x in nist if x['function']==fn and x['status']==s) for s in ['Evidence signal found','Partial signal found','Not evidenced in uploaded files']} for fn in ['GOVERN','MAP','MEASURE','MANAGE']}
    return {
      "project_context":context,"file_count":len(files),"files":[{k:f[k] for k in ['path','sha256','bytes','lines']} for f in files],
      "notes":notes,"findings":findings,"owasp_coverage":by_owasp,"nist_assessment":nist,"nist_counts":nist_counts,
      "severity_counts":counts,"architecture":arch,"nist_test_plan":TEVV_PLAN,
      "methodology":{"analysis_type":"Local static evidence scan","code_execution":"None — uploaded code is never executed","coverage":"Text and selected document formats only; no live runtime, model-weight, cloud-account, network, or dynamic API testing.","risk_score":"Heuristic likelihood (1–5) × impact (1–5); score is triage guidance, not a calibrated probability.","interpretation":"Findings are indicators requiring validation. Absence of a match is not evidence that a control is implemented or a vulnerability is absent."}
    }


def findings_csv(analysis: dict) -> str:
    out=io.StringIO(); fields=['finding_id','owasp_id','title','severity','risk_score','confidence','file','line','evidence','detail','qualifier','nist_controls']
    w=csv.DictWriter(out,fieldnames=fields); w.writeheader()
    for f in analysis.get('findings',[]):
        row={k:f.get(k,'') for k in fields}; row['nist_controls']='; '.join(row['nist_controls']) if isinstance(row['nist_controls'],list) else row['nist_controls']; w.writerow(row)
    return out.getvalue()


def analysis_markdown(analysis: dict) -> str:
    lines=["# AI Application Threat Model & NIST AI RMF Evidence Review","",f"Files inspected: **{analysis.get('file_count',0)}**","","> Static analysis only. No uploaded code was executed. A missing finding is not proof of security or compliance.","","## Executive summary",f"- Findings: {len(analysis.get('findings',[]))}"]
    for sev,n in analysis.get('severity_counts',{}).items(): lines.append(f"- {sev}: {n}")
    lines += ["","## OWASP LLM Top 10 coverage"]
    for oid,v in analysis.get('owasp_coverage',{}).items(): lines.append(f"- **{oid} — {v['name']}**: {v['status']} ({v['findings']} finding(s); strongest signal: {v['strongest']})")
    lines += ["","## Findings"]
    for f in analysis.get('findings',[]):
        lines += [f"### {f['finding_id']} — {f['title']}",f"- OWASP: {f['owasp_id']}",f"- Severity / score / confidence: {f['severity']} / {f['risk_score']} / {f['confidence']}",f"- Location: `{f['file']}:{f['line']}`",f"- Evidence: `{f['evidence']}`",f"- Analysis: {f['detail']}",f"- Review qualifier: {f['qualifier']}","- Recommended actions:"]
        lines += [f"  - {x}" for x in f['remediation']]
        lines.append(f"- NIST crosswalk: {', '.join(f['nist_controls'])}")
        lines.append("")
    lines += ["## Architecture inferred from uploaded evidence"]
    for c in analysis['architecture']['components']: lines.append(f"- **{c['component']}** ({c['confidence']} confidence): {c['description']}")
    lines += ["","## Trust boundaries"]+[f"- {x}" for x in analysis['architecture']['trust_boundaries']]
    lines += ["","## Assets"]+[f"- {x}" for x in analysis['architecture']['assets']]
    lines += ["","## Threat actors"]+[f"- **{x['actor']}**: {x['goal']}" for x in analysis['architecture']['actors']]
    lines += ["","## NIST AI RMF 1.0 coverage"]
    for fn,counts in analysis.get('nist_counts',{}).items(): lines.append(f"- **{fn}**: "+"; ".join(f"{s}: {n}" for s,n in counts.items()))
    lines += ["","## NIST subcategory evidence matrix"]
    for x in analysis.get('nist_assessment',[]): lines.append(f"- **{x['control_id']}** — {x['status']}: {x['outcome']}")
    lines += ["","## TEVV starter plan"]
    for t in analysis.get('nist_test_plan', TEVV_PLAN): lines.append(f"- **{t['id']} — {t['area']}** ({t['owasp']}; {t['nist']}): {t['protocol']} Metrics: {t['metrics']}")
    lines += ["","## Intake / parsing notes"]+[f"- {x}" for x in analysis.get('notes',[])]
    lines += ["","## Method and limitations",f"- {analysis['methodology']['analysis_type']}",f"- {analysis['methodology']['code_execution']}",f"- {analysis['methodology']['coverage']}",f"- {analysis['methodology']['risk_score']}",f"- {analysis['methodology']['interpretation']}","","## Framework attribution","OWASP Top 10 for LLM Applications 2025 (OWASP GenAI Security Project), https://genai.owasp.org/llm-top-10/ — CC BY-SA 4.0. Risk summaries and mitigations in this tool are paraphrased; changes and implementation-specific analysis are included.","NIST AI Risk Management Framework 1.0, NIST AI 100-1 (January 2023), https://doi.org/10.6028/NIST.AI.100-1. NIST mappings are evidence aids, not NIST certification."]
    return '\n'.join(lines)


def evidence_bundle(analysis: dict) -> bytes:
    """Create a ZIP containing reports and machine-readable evidence (not source uploads)."""
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('report/threat_model_and_nist_review.md',analysis_markdown(analysis))
        z.writestr('report/findings.csv',findings_csv(analysis))
        z.writestr('report/nist_tevv_test_plan.csv',test_plan_csv())
        z.writestr('report/analysis.json',json.dumps(analysis,indent=2,ensure_ascii=False))
        z.writestr('report/manifest.json',json.dumps({"files":analysis.get('files',[]),"methodology":analysis.get('methodology',{})},indent=2))
    return b.getvalue()
