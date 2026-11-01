from __future__ import annotations
import json
from pathlib import Path
import pandas as pd
import streamlit as st
from analyzer import analyze_project, analysis_markdown, findings_csv, test_plan_csv, evidence_bundle, OWASP, NIST_DOC

st.set_page_config(page_title="AI ThreatLens | LLM Security & AI RMF", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
:root { --ink:#172033; }
.block-container {padding-top:1.5rem; padding-bottom:3rem; max-width:1500px;}
[data-testid="stSidebar"] {border-right:1px solid rgba(128,140,160,.18);}
.hero {padding:1.25rem 1.5rem; border-radius:18px; background:linear-gradient(118deg,#101f3a 0%,#173b66 55%,#17636b 100%); color:#fff; margin-bottom:1rem;}
.hero h1 {font-size:2rem; margin:0 0 .35rem 0; color:#fff;}
.hero p {opacity:.9; margin:0;}
.kpi {padding:1rem 1.1rem; border:1px solid rgba(128,140,160,.22); border-radius:14px; min-height:104px;}
.kpi .num {font-size:1.85rem; font-weight:700; line-height:1.2;}
.kpi .lbl {font-size:.83rem; opacity:.72; margin-top:.3rem;}
.pill {display:inline-block; border-radius:999px; padding:.18rem .62rem; font-size:.76rem; font-weight:700; border:1px solid rgba(130,140,155,.3);}
.small-muted {font-size:.85rem; opacity:.72;}
.section-gap {margin-top:1.1rem;}
</style>
""", unsafe_allow_html=True)

if "reset_counter" not in st.session_state: st.session_state.reset_counter=0
if "analysis" not in st.session_state: st.session_state.analysis=None
if "uploaded_names" not in st.session_state: st.session_state.uploaded_names=[]


def metric(label, value, suffix=""):
    st.markdown(f'<div class="kpi"><div class="num">{value}{suffix}</div><div class="lbl">{label}</div></div>', unsafe_allow_html=True)


def severity_color(sev):
    return {"Critical":"#b42318","High":"#c65d12","Medium":"#9a6700","Low":"#526178"}.get(sev,"#526178")


def require_analysis():
    if not st.session_state.analysis:
        st.info("Upload your application files and run an analysis to populate this dashboard.")
        st.page_link if False else None
        return False
    return True


def render_finding(f):
    with st.expander(f"{f['severity']}  ·  {f['owasp_id']}  ·  {f['title']}  —  {f['file']}:{f['line']}", expanded=False):
        c1,c2,c3=st.columns(3)
        c1.metric("Risk triage score",f"{f['risk_score']}/25")
        c2.metric("Confidence",f["confidence"])
        c3.metric("Finding type",f["finding_type"])
        st.markdown("**Evidence excerpt (secret-like values redacted)**")
        st.code(f["evidence"], language="text")
        st.markdown("**Why this matters**")
        st.write(f["detail"])
        st.caption(f["qualifier"])
        st.markdown("**Recommended actions**")
        for x in f["remediation"]: st.markdown(f"- {x}")
        st.markdown("**NIST AI RMF crosswalk:** " + ", ".join(f["nist_controls"]))
        st.caption("Static evidence location: " + f["file"] + f":{f['line']} · Rule " + f["rule_id"])


with st.sidebar:
    st.markdown("## 🛡️ AI ThreatLens")
    st.caption("Local LLM security and AI risk review")
    page=st.radio("Workspace",["Upload & Analyze","OWASP Threat Model","NIST AI RMF","Evidence & Export"],label_visibility="collapsed")
    st.divider()
    if st.button("↻ Reset workspace", use_container_width=True, type="secondary"):
        st.session_state.analysis=None
        st.session_state.uploaded_names=[]
        st.session_state.reset_counter += 1
        for k in list(st.session_state.keys()):
            if k.startswith("nist_editor_"): del st.session_state[k]
        st.rerun()
    st.caption("Reset clears the in-memory upload set and analysis from this app session.")
    st.divider()
    st.markdown("**Framework references**")
    st.markdown("[OWASP LLM Top 10 — 2025](https://genai.owasp.org/llm-top-10/)")
    st.markdown("[NIST AI RMF 1.0](https://doi.org/10.6028/NIST.AI.100-1)")
    st.caption("No external model/API key is required. Files are processed locally in the running app process.")

if page == "Upload & Analyze":
    st.markdown('<div class="hero"><h1>AI application security review</h1><p>Upload source, prompts, configuration, architecture documents, model manifests, and policies. Review OWASP LLM Top 10 risks and NIST AI RMF 1.0 evidence separately.</p></div>',unsafe_allow_html=True)
    st.subheader("1. Upload application material")
    st.write("Choose one or more files, or upload a ZIP of the application repository. You can include code, dependency manifests, prompt templates, IaC/configuration, architecture notes, and governance documents.")
    uploaded=st.file_uploader("Application files",type=None,accept_multiple_files=True,key=f"uploader_{st.session_state.reset_counter}",help="ZIP archives are inspected safely without executing code. The app ignores common dependency/build folders and applies file-size limits.")
    st.subheader("2. Add optional application context")
    with st.form("analysis_form"):
        col1,col2=st.columns(2)
        with col1:
            app_name=st.text_input("Application / project name",placeholder="e.g. Internal knowledge assistant")
            purpose=st.text_area("Intended purpose and users",placeholder="What does the AI application do? Who uses it?",height=100)
        with col2:
            data_types=st.text_area("Data and connected systems",placeholder="e.g. customer PII, internal wiki, CRM, ticketing API, vector database",height=100)
            impact=st.text_input("Potential impact / risk context",placeholder="e.g. internal productivity; hiring or customer decisions; regulated data")
        submitted=st.form_submit_button("🔎 Analyze uploaded files",type="primary",use_container_width=True,disabled=not bool(uploaded))
    if submitted:
        try:
            payload=[(f.name,f.getvalue()) for f in uploaded]
            context={"application":app_name,"purpose_and_users":purpose,"data_and_integrations":data_types,"impact_context":impact}
            with st.spinner("Inspecting file contents and building evidence maps…"):
                result=analyze_project(payload,context)
            st.session_state.analysis=result
            st.session_state.uploaded_names=[f.name for f in uploaded]
            st.success(f"Analysis complete. Inspected {result['file_count']} readable file(s); generated {len(result['findings'])} review finding(s).")
        except Exception as e:
            st.error(f"Analysis failed safely: {type(e).__name__}: {e}")
    if st.session_state.analysis:
        a=st.session_state.analysis
        st.divider(); st.subheader("Current workspace")
        c1,c2,c3,c4=st.columns(4)
        with c1: metric("Files inspected",a['file_count'])
        with c2: metric("Findings to review",len(a['findings']))
        with c3: metric("OWASP categories",10)
        with c4: metric("NIST subcategories",NIST_DOC['control_count'])
        st.caption("Current files: " + ", ".join(st.session_state.uploaded_names[:12]) + (" …" if len(st.session_state.uploaded_names)>12 else ""))
        st.info("Open **OWASP Threat Model** and **NIST AI RMF** in the sidebar for the separate dashboards. Use **Evidence & Export** to download reports.")
    with st.expander("What the scan does — and does not do",expanded=False):
        st.markdown("""
**Included:** source/configuration/document text scanning; heuristic detection mapped to all ten OWASP LLM 2025 categories; inferred components, actors, assets, trust boundaries, and evidence-linked attack scenarios; NIST AI RMF 1.0 Core subcategory evidence mapping.

**Not included:** executing uploaded code, dynamic testing, model-behaviour testing, cloud-account inspection, network crawling of the submitted application, dependency CVE lookups, model-weight inspection, or proof of compliance. A static indicator needs human validation; no match does not prove a control exists.

**Limits:** common source, configuration, text, PDF, DOCX, PPTX, and XLSX formats are supported. Encrypted files and most binary model weights are not semantically inspected. Size and file-count limits are applied.
""")

elif page == "OWASP Threat Model":
    st.markdown('<div class="hero"><h1>OWASP LLM Top 10 — Threat Model</h1><p>Evidence-led security signals, attack surfaces, trust boundaries, and recommended mitigations.</p></div>',unsafe_allow_html=True)
    if require_analysis():
        a=st.session_state.analysis
        c1,c2,c3,c4=st.columns(4)
        with c1: metric("Critical",a['severity_counts']['Critical'])
        with c2: metric("High",a['severity_counts']['High'])
        with c3: metric("Medium",a['severity_counts']['Medium'])
        with c4: metric("Low",a['severity_counts']['Low'])
        st.subheader("Threat-model overview")
        arch=a['architecture']
        x,y=st.columns([1.2,1])
        with x:
            st.markdown("**Architecture components inferred from uploaded evidence**")
            for c in arch['components']:
                st.markdown(f"- **{c['component']}** · {c['confidence']} confidence  ")
                st.caption(c['description'] + (" Evidence paths: " + ", ".join(c['evidence']) if c['evidence'] else ""))
        with y:
            st.markdown("**Protected assets / security objectives**")
            for xasset in arch['assets']: st.markdown(f"- {xasset}")
        st.markdown("**Trust boundaries to validate**")
        for b in arch['trust_boundaries']: st.markdown(f"- {b}")
        st.markdown("**Threat actors**")
        cols=st.columns(2)
        for i,actor in enumerate(arch['actors']):
            with cols[i%2]:
                st.markdown(f"**{actor['actor']}**")
                st.caption(actor['goal'] + " · " + actor['trust'])
        st.divider(); st.subheader("OWASP category coverage")
        cover=a['owasp_coverage']
        rows=[]
        for r in OWASP:
            c=cover[r['id']]
            rows.append({"ID":r['id'],"Risk":r['name'],"Assessment":c['status'],"Signals":c['findings'],"Strongest severity":c['strongest']})
        st.dataframe(pd.DataFrame(rows),hide_index=True,use_container_width=True)
        st.caption("‘No indicator found’ means the static rules did not detect a signal. It is not a pass or a vulnerability-free result.")
        st.subheader("Risk-by-risk detail")
        for r in OWASP:
            cov=cover[r['id']]
            with st.expander(f"{r['id']} · {r['name']} — {cov['status']} ({cov['findings']} signal(s))"):
                st.write(r['summary'])
                st.markdown("**Attack surface**: " + r['attack_surface'])
                st.markdown("**Assets**: " + r['assets'])
                st.markdown("**Representative attack scenarios**")
                for s in r['scenarios']: st.markdown(f"- {s}")
                st.markdown("**Mitigations**")
                for m in r['mitigations']: st.markdown(f"- {m}")
                st.markdown("**NIST crosswalk**: " + ", ".join(r['nist']))
                st.markdown(f"**Official OWASP entry:** [Open {r['id']} — {r['name']}]({r['url']})")
                fs=[f for f in a['findings'] if f['owasp_id']==r['id']]
                if fs:
                    st.markdown("**Findings from this upload**")
                    for f in fs: render_finding(f)
                else:
                    st.info("No direct static indicator found. Validate with architecture review, configuration review, and runtime/adversarial tests.")
        st.subheader("Evidence-linked attack paths")
        if arch['scenarios']:
            for sc in arch['scenarios']:
                with st.expander(f"{sc['severity']} · {sc['title']} · {sc['entry_point']}"):
                    st.write(sc['attack_path'])
                    st.code(sc['evidence'],language="text")
        else:
            st.info("No specific attack path could be tied to a code line. Use the threat surfaces and OWASP review prompts above for manual threat discovery.")

elif page == "NIST AI RMF":
    st.markdown('<div class="hero"><h1>NIST AI RMF 1.0 — Evidence Dashboard</h1><p>GOVERN · MAP · MEASURE · MANAGE — subcategory-by-subcategory evidence review.</p></div>',unsafe_allow_html=True)
    if require_analysis():
        a=st.session_state.analysis
        st.markdown("The uploaded reference is **NIST AI 100-1, AI RMF 1.0 (January 2023)**. This dashboard uses all **72 Core subcategories** as an evidence-mapping aid. It does not certify compliance. NIST describes the Playbook as a voluntary, customizable menu rather than a rigid checklist.")
        fns=["GOVERN","MAP","MEASURE","MANAGE"]
        cols=st.columns(4)
        for i,fn in enumerate(fns):
            c=a['nist_counts'][fn]
            with cols[i]:
                metric(fn, sum(c.values()), " controls")
                st.caption(f"Evidence: {c['Evidence signal found']} · Partial: {c['Partial signal found']} · Not evidenced: {c['Not evidenced in uploaded files']}")
        selected=st.radio("Framework function",fns,horizontal=True)
        rows=[x for x in a['nist_assessment'] if x['function']==selected]
        df=pd.DataFrame([{"Control":x['control_id'],"Category":x['category'],"Outcome":x['outcome'],"Evidence status":x['status'],"Matched terms":", ".join(x['matched_terms']),"Reviewer note":x['review_note']} for x in rows])
        st.markdown(f"### {selected.title()} — {len(rows)} subcategories")
        edited=st.data_editor(df,hide_index=True,use_container_width=True,disabled=["Control","Category","Outcome","Matched terms"],key=f"nist_editor_{selected}",column_config={
            "Evidence status":st.column_config.SelectboxColumn("Evidence status",options=["Evidence signal found","Partial signal found","Not evidenced in uploaded files","Validated by reviewer","Not applicable (reviewer)"],required=True),
            "Reviewer note":st.column_config.TextColumn("Reviewer note",width="large")
        })
        updated={row['Control']:row for _,row in edited.iterrows()}
        for item in a['nist_assessment']:
            if item['control_id'] in updated:
                item['status']=updated[item['control_id']]['Evidence status']
                item['review_note']=updated[item['control_id']]['Reviewer note']
        st.caption("Reviewer edits are retained in this browser session and included in downloaded reports. ‘Evidence signal found’ remains a code/document signal, not proof that the outcome is achieved.")
        st.subheader("TEVV starter protocols")
        st.caption("A customizable menu of test, evaluation, verification, and validation activities aligned to NIST MEASURE/MANAGE. Select and tailor tests to the system's context and risk tolerance; this is not a pass/fail checklist.")
        for test in a.get("nist_test_plan", []):
            with st.expander(f"{test['id']} · {test['area']}  |  {test['owasp']}"):
                st.write(test["protocol"])
                st.markdown("**Suggested measures**")
                st.write(test["metrics"])
                st.markdown("**Evidence to retain**")
                st.write(test["evidence"])
                st.caption("NIST crosswalk: " + test["nist"])

        with st.expander("NIST trustworthiness characteristics from AI RMF 1.0"):
            for x in ["Valid and reliable","Safe","Secure and resilient","Accountable and transparent","Explainable and interpretable","Privacy-enhanced","Fair, with harmful bias managed"]:
                st.markdown(f"- {x}")
        with st.expander("How to use the evidence states"):
            st.markdown("""
- **Evidence signal found:** multiple relevant terms were located in the upload/context; a reviewer must verify the evidence is substantive, current, approved, and operational.
- **Partial signal found:** one or a small number of terms were found; evidence is incomplete or ambiguous.
- **Not evidenced in uploaded files:** no matching terms were found in the submitted material. This does not mean the organization lacks the control.
- **Validated by reviewer / Not applicable:** manual states that you can use after inspecting records, interviewing control owners, and documenting rationale.

NIST AI RMF risk is contextual: consider likelihood and magnitude of harm, affected groups, deployment setting, uncertainty, risk tolerance, residual risk, and stakeholder input. Technical source code cannot prove governance, training, oversight, or real-world impact assessment.
""")

elif page == "Evidence & Export":
    st.markdown('<div class="hero"><h1>Evidence & Export</h1><p>Download the full findings, line-level evidence, NIST control mapping, and a portable review bundle.</p></div>',unsafe_allow_html=True)
    if require_analysis():
        a=st.session_state.analysis
        st.markdown("**Files inspected**")
        st.dataframe(pd.DataFrame(a['files']),hide_index=True,use_container_width=True)
        if a['notes']:
            st.markdown("**Skipped / parsing notes**")
            for n in a['notes']: st.caption("• " + n)
        st.markdown("**Export reports**")
        c1,c2=st.columns(2)
        with c1:
            st.download_button("⬇ Findings CSV",findings_csv(a),file_name="ai_threat_findings.csv",mime="text/csv",use_container_width=True)
            st.download_button("⬇ NIST TEVV test plan CSV",test_plan_csv(),file_name="nist_tevv_test_plan.csv",mime="text/csv",use_container_width=True)
        with c2:
            st.download_button("⬇ Full analysis JSON",json.dumps(a,indent=2,ensure_ascii=False),file_name="ai_threat_analysis.json",mime="application/json",use_container_width=True)
            st.download_button("⬇ Threat model & NIST report (Markdown)",analysis_markdown(a),file_name="ai_threat_model_nist_review.md",mime="text/markdown",use_container_width=True)
            st.download_button("⬇ Evidence bundle (ZIP)",evidence_bundle(a),file_name="ai_threat_model_evidence_bundle.zip",mime="application/zip",use_container_width=True)
        st.divider(); st.markdown("**Methodology and limitations**")
        for k,v in a['methodology'].items(): st.markdown(f"- **{k.replace('_',' ').title()}:** {v}")
        st.markdown("**Framework sources**")
        st.markdown("- OWASP GenAI Security Project, [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/), including the ten individual risk entries. Licensed CC BY-SA 4.0.")
        st.markdown("- NIST, [AI Risk Management Framework 1.0, NIST AI 100-1](https://doi.org/10.6028/NIST.AI.100-1), January 2023. Framework mappings are paraphrased from the supplied PDF's Core Tables 1–4.")

st.sidebar.caption("Build 1.0 · Local static evidence scan")
