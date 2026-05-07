"""
frontend/pages/endpoint_analysis.py — Endpoint Analysis Bot Dashboard
────────────────────────────────────────────────────────────────────
Production-ready Streamlit dashboard for endpoint analysis results.
Integrates with Decision Bot for correlated analysis.
"""
import json
import os
import requests
import textwrap

import streamlit as st
import plotly.graph_objects as go

API = os.getenv("API_URL", "http://localhost:8000")

st.set_page_config(page_title="Endpoint Analysis Bot", page_icon="🔬",
                   layout="wide", initial_sidebar_state="expanded")

st.markdown("""<style>
[data-testid="stAppViewContainer"]{background:#07070f;}
[data-testid="stSidebar"]{background:#0d0d1a;border-right:1px solid #1a1a2e;}
.finding-card{background:#0d0d1a;border-left:4px solid #e53e3e;
              border-radius:0 8px 8px 0;padding:14px 16px;margin:8px 0;}
.finding-card.HIGH{border-left-color:#dd6b20;}
.finding-card.MEDIUM{border-left-color:#d69e2e;}
.finding-card.LOW{border-left-color:#38a169;}
.finding-card.INFO{border-left-color:#3182ce;}
.proc-node{background:#0d0d1a;border:1px solid #1a1a2e;border-radius:6px;
           padding:8px 12px;margin:3px 0;font-family:monospace;font-size:12px;}
.proc-node.suspicious{border-left:3px solid #e53e3e;background:#1a0808;}
.proc-node.CRITICAL{border-left:4px solid #e53e3e;background:#200505;}
.proc-node.HIGH{border-left:4px solid #dd6b20;background:#1a1005;}
.proc-node.MEDIUM{border-left:4px solid #d69e2e;background:#16140a;}
.chain-card{background:#0f0a00;border:1px solid #dd6b2044;border-radius:8px;
            padding:12px 16px;margin:6px 0;}
.malware-card{background:#150000;border:1px solid #e53e3e44;border-radius:10px;padding:18px;margin:8px 0;}
.ctx-card{background:#0a0f1a;border:1px solid #3182ce44;border-radius:8px;padding:14px;margin-bottom:16px;}
</style>""", unsafe_allow_html=True)

RISK_C={"CRITICAL":"#e53e3e","HIGH":"#dd6b20","MEDIUM":"#d69e2e","LOW":"#38a169",
        "CLEAN":"#38a169","UNKNOWN":"#718096"}
VERD_C={"ISOLATE":"#e53e3e","INVESTIGATE":"#dd6b20","MONITOR":"#d69e2e","CLEAN":"#38a169"}
RISK_W={"CRITICAL":5,"HIGH":4,"MEDIUM":3,"LOW":2,"CLEAN":1,"UNKNOWN":0}
SEV_C ={"CRITICAL":"#e53e3e","HIGH":"#dd6b20","MEDIUM":"#d69e2e","LOW":"#38a169","BENIGN":"#718096","INFO":"#3182ce"}
KC_STAGES=["Reconnaissance","Weaponization","Delivery","Exploitation",
           "Installation","C2","Actions on Objectives"]

# ── helpers ───────────────────────────────────────────────────────────────────

def tag(text, color="#718096"):
    return f'<span style="display:inline-block;background:{color}18;border:1px solid {color}44;color:{color};padding:2px 9px;border-radius:3px;font-size:11px;font-family:monospace;margin:2px">{text}</span>'

def mitre_link(t):
    url = f"https://attack.mitre.org/techniques/{t.replace('.','/')}"
    return f'<a href="{url}" target="_blank" style="color:#63b3ed;font-size:11px;font-family:monospace">{t}</a>'

def render_finding(f: dict):
    sev   = f.get("severity","INFO")
    color = RISK_C.get(sev,"#718096")
    mt    = f.get("mitre_ttp","")
    mt_html = mitre_link(mt) if mt else ""
    ev    = f.get("evidence","—")
    # Convert list to string if needed
    if isinstance(ev, list):
        ev = ", ".join(str(e) for e in ev)
    # wrap long evidence
    ev_disp = textwrap.shorten(ev, width=400, placeholder="…")
    st.markdown(f"""
    <div class="finding-card {sev}">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span style="color:{color};font-weight:700;font-size:14px">{f.get("title","")}</span>
        <span style="display:flex;gap:8px;align-items:center">
          {mt_html}
          <span style="background:{color}22;color:{color};padding:2px 8px;
                border-radius:3px;font-size:11px;font-weight:700">{sev}</span>
        </span>
      </div>
      <div style="color:#a0aec0;font-size:13px;margin-top:6px;line-height:1.6">{f.get("detail","")}</div>
      <div style="color:#718096;font-size:11px;margin-top:5px;font-family:monospace;
                  word-break:break-all;background:#050510;padding:6px 8px;border-radius:4px">
        {ev_disp}
      </div>
      <div style="color:#4ade80;font-size:12px;margin-top:6px">▶ {f.get("recommendation","—")}</div>
    </div>""", unsafe_allow_html=True)


# ── Decision Bot context panel ────────────────────────────────────────────────

def render_context_panel(ctx: dict):
    if not ctx: return
    sev_c = RISK_C.get(ctx.get("severity",""),"#718096")
    st.markdown(f"""
    <div class="ctx-card">
      <div style="font-size:11px;color:#3182ce;letter-spacing:3px;margin-bottom:8px">
        📡 DECISION BOT CONTEXT — CORRELATED ANALYSIS
      </div>
      <div style="display:flex;gap:20px;flex-wrap:wrap;font-size:13px;color:#718096">
        <span>Verdict: <strong style="color:{RISK_C.get(ctx.get('verdict',''),'#fff')}">{ctx.get('verdict','—')}</strong></span>
        <span>Confidence: <strong style="color:#e2e8f0">{ctx.get('confidence_pct','—')}%</strong></span>
        <span>Severity: <strong style="color:{sev_c}">{ctx.get('severity','—')}</strong></span>
        <span>Stage: <strong style="color:#e2e8f0">{ctx.get('kill_chain_stage','—')}</strong></span>
      </div>
      {f'<div style="color:#a0aec0;font-size:12px;margin-top:8px;line-height:1.6">{ctx["attack_narrative"][:300]}</div>' if ctx.get("attack_narrative") else ""}
      <div style="margin-top:8px">
        {" ".join([tag(t,"#3182ce") for t in ctx.get("mitre_ttps",[])])}
        {tag(ctx["src_ip"],"#38a169") if ctx.get("src_ip") else ""}
        {tag(ctx["domain"],"#9f7aea") if ctx.get("domain") else ""}
        {tag(ctx["file_hash"][:16]+"…","#dd6b20") if ctx.get("file_hash") else ""}
      </div>
    </div>""", unsafe_allow_html=True)


# ── Process tree renderer ──────────────────────────────────────────────────────

def render_process_node(node: dict, depth: int = 0):
    susp  = node.get("suspicious", False)
    sev   = node.get("severity", "BENIGN")
    color = SEV_C.get(sev, "#718096")
    indent = "&nbsp;" * (depth * 4)
    arrow  = "└─ " if depth > 0 else ""
    mt     = node.get("mitre_ttp","")
    mt_html = f' {mitre_link(mt)}' if mt else ""
    reason = node.get("suspicion_reason","")
    owner  = node.get("owner","")
    pid    = node.get("pid","")
    cmd    = node.get("cmdline","") or ""
    cmd_disp = textwrap.shorten(cmd, width=120, placeholder="…") if cmd else ""
    cls   = f"proc-node {'suspicious ' + sev if susp else ''}"

    pid_str   = f'<span style="color:#4a5568;font-size:10px">[{pid}]</span> ' if pid else ""
    owner_str = f'<span style="color:#4a5568;font-size:10px">({owner})</span> ' if owner else ""
    name_c    = color if susp else "#a0aec0"
    cmd_str   = f'<div style="color:#718096;font-size:10px;margin-top:2px;padding-left:{depth*16+16}px">{cmd_disp}</div>' if cmd_disp else ""
    reason_str= f'<div style="color:{color};font-size:11px;margin-top:2px;padding-left:{depth*16+16}px">⚠ {reason}{mt_html}</div>' if reason else ""

    st.markdown(f"""
    <div class="{cls}" style="padding-left:{depth*16}px">
      {indent}{arrow}{pid_str}<span style="color:{name_c};font-weight:{'700' if susp else '400'}">{node.get('name','?')}</span>
      {owner_str}
      {f'<span style="background:{color}22;color:{color};padding:1px 6px;border-radius:2px;font-size:10px;font-weight:700">{sev}</span>' if susp else ""}
      {cmd_str}{reason_str}
    </div>""", unsafe_allow_html=True)

    for child in node.get("children", []):
        render_process_node(child, depth + 1)


def render_process_tree(pt_report: dict):
    if not pt_report: return
    st.markdown(f'<div style="color:#a0aec0;font-size:13px;margin-bottom:12px">{pt_report.get("summary","")}</div>', unsafe_allow_html=True)

    # Suspicious chains first
    chains = pt_report.get("suspicious_chains", [])
    if chains:
        st.markdown("**⛓ Suspicious Process Chains**")
        for ch in chains:
            sev   = ch.get("severity","MEDIUM")
            color = RISK_C.get(sev,"#718096")
            mt    = ch.get("mitre_ttp","")
            st.markdown(f"""
            <div class="chain-card">
              <div style="display:flex;justify-content:space-between">
                <span style="color:{color};font-family:monospace;font-size:13px;font-weight:700">
                  {ch.get("chain","?")}
                </span>
                <span style="background:{color}22;color:{color};padding:1px 8px;
                      border-radius:3px;font-size:11px;font-weight:700">{sev}</span>
              </div>
              <div style="color:#a0aec0;font-size:12px;margin-top:6px">{ch.get("explanation","")}</div>
              {f'<div style="margin-top:4px">{mitre_link(mt)}</div>' if mt else ""}
            </div>""", unsafe_allow_html=True)

    inj = pt_report.get("injected_processes", [])
    hol = pt_report.get("hollow_processes", [])
    if inj or hol:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**💉 Injected Processes**")
            if inj:
                for p in inj: st.markdown(f'<div style="color:#fc8181;font-family:monospace;font-size:12px">⚠ {p}</div>', unsafe_allow_html=True)
            else:
                st.caption("None detected")
        with c2:
            st.markdown("**👻 Hollow Processes**")
            if hol:
                for p in hol: st.markdown(f'<div style="color:#fc8181;font-family:monospace;font-size:12px">⚠ {p}</div>', unsafe_allow_html=True)
            else:
                st.caption("None detected")

    # Process tree
    tree = pt_report.get("process_tree", [])
    if tree:
        st.markdown("**🌳 Process Tree** (suspicious nodes highlighted)")
        for node in tree:
            render_process_node(node, 0)


def render_ghidra_report(gr: dict):
    if not gr:
        st.info("No suspicious binaries were identified in this scan.")
        st.caption("Ghidra only appears when the scan finds candidate binaries, DLLs, scripts, or dropped files worth reverse engineering.")
        st.markdown("**What to do next**")
        st.markdown("- Run the scan against a suspicious sample or endpoint with dropped binaries")
        st.markdown("- Check the Malware, Files, and Process Tree tabs for candidate paths")
        st.markdown("- If Ghidra is installed locally, set GHIDRA_ENABLE=true in .env")
        return

    enabled = gr.get("enabled", False)
    configured = gr.get("configured", False)
    color = "#38a169" if enabled else ("#dd6b20" if configured else "#718096")

    st.markdown(f"""
    <div style="background:{color}11;border:1px solid {color}44;border-radius:8px;padding:14px 16px;margin-bottom:12px">
        <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center">
            <div>
                <div style="font-size:11px;color:{color};letter-spacing:3px;margin-bottom:4px">GHIDRA-ASSISTED REVERSE ENGINEERING</div>
                <div style="color:#e2e8f0;font-size:14px;font-weight:700">{gr.get('summary','')}</div>
            </div>
            <div style="color:{color};font-size:12px;font-weight:700">{'ENABLED' if enabled else ('CONFIGURED' if configured else 'DISABLED')}</div>
        </div>
    </div>""", unsafe_allow_html=True)

    if gr.get("candidate_files"):
        st.markdown("**Candidate binaries / scripts**")
        for path in gr.get("candidate_files", [])[:12]:
            st.markdown(f'<div style="font-family:monospace;font-size:12px;color:#cbd5e0;background:#0d0d1a;padding:6px 10px;border-radius:4px;margin:4px 0;border-left:3px solid {color}">{path}</div>', unsafe_allow_html=True)
    else:
        st.info("No reverse-engineering candidates were extracted from this scan.")
        st.caption("Try scanning an endpoint with suspicious executables, dropped DLLs, or scripts in Temp/AppData/home directories.")

    if gr.get("analyzed_files"):
        st.markdown("**Triage notes**")
        for item in gr.get("analyzed_files", [])[:8]:
            indicators = ", ".join(item.get("indicators", [])) or "manual review suggested"
            st.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:6px;padding:8px 10px;margin:4px 0;color:#a0aec0"><strong style="color:#63b3ed">{item.get("path", "?")}</strong><br><span style="font-size:12px">{indicators}</span></div>', unsafe_allow_html=True)

    if gr.get("recommendations"):
        st.markdown("**Recommendations**")
        for rec in gr.get("recommendations", [])[:6]:
            st.markdown(f'<div style="background:#050f05;border:1px solid #38a16944;border-radius:6px;padding:10px 14px;margin:4px 0;color:#a0aec0">▶ {rec}</div>', unsafe_allow_html=True)

    if gr.get("error"):
        st.warning(f"⚠ {gr['error']}")


def render_volatility_report(vr: dict):
    if not vr:
        st.info("No Volatility data available in this scan.")
        st.caption("Enable Volatility and provide a memory image path to run memory forensics plugins.")
        return

    enabled = vr.get("enabled", False)
    configured = vr.get("configured", False)
    color = "#38a169" if enabled and configured else ("#dd6b20" if enabled else "#718096")

    st.markdown(f"""
    <div style="background:{color}11;border:1px solid {color}44;border-radius:8px;padding:14px 16px;margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center">
        <div>
          <div style="font-size:11px;color:{color};letter-spacing:3px;margin-bottom:4px">VOLATILITY MEMORY FORENSICS</div>
          <div style="color:#e2e8f0;font-size:14px;font-weight:700">{vr.get('summary','')}</div>
        </div>
        <div style="color:{color};font-size:12px;font-weight:700">{'READY' if configured else ('ENABLED' if enabled else 'DISABLED')}</div>
      </div>
    </div>""", unsafe_allow_html=True)

    if vr.get("memory_dump_path"):
        st.markdown("**Memory image path**")
        st.markdown(f'<div style="font-family:monospace;font-size:12px;color:#cbd5e0;background:#0d0d1a;padding:6px 10px;border-radius:4px;margin:4px 0;border-left:3px solid {color}">{vr.get("memory_dump_path")}</div>', unsafe_allow_html=True)

    if vr.get("candidate_dumps"):
        st.markdown("**Detected memory dump candidates**")
        for path in vr.get("candidate_dumps", [])[:8]:
            st.markdown(f'<div style="font-family:monospace;font-size:11px;color:#a0aec0;background:#0d0d1a;padding:4px 8px;border-radius:3px;margin:2px 0">{path}</div>', unsafe_allow_html=True)

    results = vr.get("plugin_results", [])
    if results:
        st.markdown("**Plugin execution results**")
        for result in results[:8]:
            plugin = result.get("plugin", "?")
            success = result.get("success", False)
            output = str(result.get("output", ""))
            badge = "#38a169" if success else "#e53e3e"
            st.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:6px;padding:8px 10px;margin:4px 0;color:#a0aec0"><span style="color:{badge};font-weight:700">{plugin}</span> · {"success" if success else "failed"}<br><span style="font-family:monospace;font-size:11px;white-space:pre-wrap">{output[:500]}</span></div>', unsafe_allow_html=True)

    if vr.get("recommendations"):
        st.markdown("**Recommendations**")
        for rec in vr.get("recommendations", [])[:6]:
            st.markdown(f'<div style="background:#050f05;border:1px solid #38a16944;border-radius:6px;padding:10px 14px;margin:4px 0;color:#a0aec0">▶ {rec}</div>', unsafe_allow_html=True)

    if vr.get("error"):
        st.warning(f"⚠ {vr['error']}")


# ── Malware panel ─────────────────────────────────────────────────────────────

def render_malware_report(mr: dict):
    if not mr: return
    detected = mr.get("malware_detected", False)
    families = mr.get("malware_families", [])

    if not detected:
        st.success("✓ No malware families identified")
        if mr.get("tools_identified"):
            st.markdown("**Tools identified:**")
            st.markdown(" ".join([tag(t,"#dd6b20") for t in mr["tools_identified"]]), unsafe_allow_html=True)
        return

    st.error(f"🦠 **{len(families)} malware family/families identified**")

    for fam in families:
        conf  = fam.get("confidence", 0)
        color = "#e53e3e" if conf > 70 else ("#dd6b20" if conf > 40 else "#d69e2e")
        st.markdown(f"""
        <div class="malware-card">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <span style="color:#e53e3e;font-size:20px;font-weight:900">{fam.get("name","?")}</span>
            <span style="background:{color}22;color:{color};padding:4px 14px;
                  border-radius:4px;font-size:13px;font-weight:700">
              {fam.get("type","?")} — {conf}% confidence
            </span>
          </div>
          {f'<div style="color:#718096;font-size:12px;margin-top:4px">Variant: {fam["variant"]}</div>' if fam.get("variant") else ""}
          <div style="margin-top:10px">
            <span style="color:#718096;font-size:11px">CAPABILITIES:</span><br>
            {"".join([tag(c,"#e53e3e") for c in fam.get("capabilities",[])])}
          </div>
          <div style="margin-top:8px">
            <span style="color:#718096;font-size:11px">EVIDENCE:</span>
            {"".join([f'<div style="color:#fc8181;font-size:12px;font-family:monospace;margin:2px 0">• {e}</div>' for e in fam.get("evidence",[])])}
          </div>
        </div>""", unsafe_allow_html=True)

        iocs = fam.get("iocs", {})
        has_iocs = any(iocs.get(k) for k in ["files","registry","network","mutexes","hashes"])
        if has_iocs:
            with st.expander(f"IOCs for {fam.get('name','?')}"):
                for k, vals in iocs.items():
                    if vals:
                        st.markdown(f"**{k.title()}:** " + " ".join([tag(v,"#e53e3e") for v in vals[:6]]), unsafe_allow_html=True)

    # Obfuscation
    if mr.get("packed_or_obfuscated"):
        st.warning(f"⚠ **Obfuscation/packing detected:** {', '.join(mr.get('obfuscation_techniques',[]))}")

    # Tools
    tools = mr.get("tools_identified",[])
    if tools:
        st.markdown("**Attack tools identified:**")
        st.markdown(" ".join([tag(t,"#dd6b20") for t in tools]), unsafe_allow_html=True)

    st.markdown(f'<div style="color:#a0aec0;font-size:13px;margin-top:10px">{mr.get("summary","")}</div>', unsafe_allow_html=True)


# ── Attack classification panel ───────────────────────────────────────────────

def render_attack_report(ar: dict):
    if not ar: return
    attack_type = ar.get("attack_type","Unknown")
    stage       = ar.get("current_stage","Unknown")
    actor       = ar.get("threat_actor_profile",{})
    exfil       = ar.get("data_exfiltration_risk","UNKNOWN")
    lateral     = ar.get("lateral_movement_detected",False)
    dwell       = ar.get("dwell_time_estimate","Unknown")
    vector      = ar.get("attack_vector","Unknown")

    exfil_c = {"HIGH":"#e53e3e","MEDIUM":"#d69e2e","LOW":"#38a169","NONE":"#38a169"}.get(exfil,"#718096")
    soph_c  = {"Nation-State":"#e53e3e","Advanced":"#dd6b20","Intermediate":"#d69e2e",
               "Basic":"#38a169","Script Kiddie":"#718096"}.get(actor.get("sophistication",""),"#718096")

    # Top metrics
    m1,m2,m3,m4 = st.columns(4)
    m1.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:14px;text-align:center"><div style="font-size:10px;color:#718096;letter-spacing:2px">ATTACK TYPE</div><div style="font-size:18px;font-weight:900;color:#e53e3e;margin-top:4px">{attack_type}</div></div>', unsafe_allow_html=True)
    m2.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:14px;text-align:center"><div style="font-size:10px;color:#718096;letter-spacing:2px">CURRENT STAGE</div><div style="font-size:14px;font-weight:700;color:#dd6b20;margin-top:4px">{stage}</div></div>', unsafe_allow_html=True)
    m3.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:14px;text-align:center"><div style="font-size:10px;color:#718096;letter-spacing:2px">EXFIL RISK</div><div style="font-size:18px;font-weight:900;color:{exfil_c};margin-top:4px">{exfil}</div></div>', unsafe_allow_html=True)
    m4.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:14px;text-align:center"><div style="font-size:10px;color:#718096;letter-spacing:2px">DWELL TIME</div><div style="font-size:14px;font-weight:700;color:#a0aec0;margin-top:4px">{dwell}</div></div>', unsafe_allow_html=True)

    st.markdown("")

    al, ar_col = st.columns(2)
    with al:
        # Threat actor
        st.markdown("**Threat Actor Profile**")
        st.markdown(f"""
        <div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:14px">
          <div style="font-size:18px;font-weight:900;color:{soph_c}">{actor.get("sophistication","Unknown")}</div>
          <div style="font-size:12px;color:#718096;margin-top:4px">Sophistication</div>
          <div style="margin-top:10px;font-size:13px;color:#a0aec0">
            <span style="color:#718096">Motivation:</span> {actor.get("motivation","Unknown")}<br>
            <span style="color:#718096">Likely group:</span> <strong style="color:#e2e8f0">{actor.get("likely_group","Unknown")}</strong><br>
            <span style="color:#718096">Initial vector:</span> {vector}<br>
            <span style="color:#718096">Lateral movement:</span>
            <span style="color:{'#e53e3e' if lateral else '#38a169'}">{'YES ⚠' if lateral else 'Not detected'}</span>
          </div>
        </div>""", unsafe_allow_html=True)
        if actor.get("ttps_match"):
            st.caption(actor["ttps_match"])

        # Campaign indicators
        ci = ar.get("campaign_indicators",[])
        if ci:
            st.markdown("**Campaign Indicators**")
            for c in ci:
                st.markdown(f'<div style="background:#0a0f1a;border-left:3px solid #3182ce;padding:6px 10px;margin:3px 0;color:#a0aec0;font-size:12px">{c}</div>', unsafe_allow_html=True)

    with ar_col:
        # Kill chain progress
        st.markdown("**Kill Chain Progress**")
        kc_completed = [s.get("stage","") for s in ar.get("kill_chain_stages_completed",[])]
        for stage_name in KC_STAGES:
            done    = stage_name in kc_completed or any(stage_name.lower() in s.lower() for s in kc_completed)
            current = ar.get("current_stage","") and (stage_name.lower() in ar.get("current_stage","").lower())
            color   = "#e53e3e" if current else ("#dd6b20" if done else "#1a1a2e")
            icon    = "🔴" if current else ("🟠" if done else "⬜")
            border  = f"border:1px solid {color}66" if done else "border:1px solid #1a1a2e"
            st.markdown(f'<div style="background:{color}22;{border};border-radius:5px;padding:6px 12px;margin:3px 0;font-size:12px;color:{"#e2e8f0" if done else "#4a5568"}">{icon} {stage_name}</div>', unsafe_allow_html=True)

    # Kill chain detail
    stages = ar.get("kill_chain_stages_completed",[])
    if stages:
        st.markdown("**Kill Chain Stage Evidence**")
        for s in stages:
            sname  = s.get("stage","?")
            evid   = s.get("evidence","")
            ttps   = s.get("mitre_techniques",[])
            st.markdown(f"""
            <div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:6px;padding:12px;margin:6px 0">
              <div style="color:#dd6b20;font-weight:700;font-size:13px">{sname}</div>
              <div style="color:#a0aec0;font-size:12px;margin-top:4px">{evid[:300]}</div>
              <div style="margin-top:6px">{"".join([mitre_link(t) + " " for t in ttps[:6]])}</div>
            </div>""", unsafe_allow_html=True)

    # MITRE TTPs
    all_ttps = ar.get("full_mitre_ttps",[])
    if all_ttps:
        st.markdown("**All MITRE ATT&CK TTPs**")
        st.markdown(" ".join([mitre_link(t) for t in all_ttps]), unsafe_allow_html=True)

    st.markdown(f'<div style="color:#a0aec0;font-size:13px;margin-top:12px;line-height:1.7">{ar.get("summary","")}</div>', unsafe_allow_html=True)


# ── Main report renderer ──────────────────────────────────────────────────────

def render_report(report: dict):
    risk      = report.get("overall_risk","UNKNOWN")
    color     = RISK_C.get(risk,"#718096")
    verdict   = report.get("recommended_verdict","INVESTIGATE")
    vcol      = VERD_C.get(verdict,"#718096")
    comp      = report.get("compromise_likelihood",0)
    active    = report.get("active_threat",False)
    ctx       = report.get("decision_bot_context",{})
    mr        = report.get("malware_report",{})
    ar        = report.get("attack_report",{})
    ptr       = report.get("process_tree_report",{})
    gr        = report.get("ghidra_report",{})
    vr        = report.get("volatility_report",{})
    domain_rs = report.get("domain_reports",[])

    # Decision bot context banner
    if ctx: render_context_panel(ctx)

    # Main verdict banner
    active_badge = '<span style="background:#e53e3e;color:#fff;padding:3px 12px;border-radius:3px;font-size:12px;font-weight:700;margin-left:12px;animation:pulse 1s infinite">🔴 ACTIVE THREAT</span>' if active else ""
    mal_names = [f["name"] for f in mr.get("malware_families",[])]
    mal_badge = " ".join([f'<span style="background:#e53e3e22;border:1px solid #e53e3e44;color:#fc8181;padding:2px 8px;border-radius:3px;font-size:11px;font-family:monospace;margin-left:4px">🦠 {n}</span>' for n in mal_names]) if mal_names else ""

    st.markdown(f"""
    <div style="background:{color}0f;border:1px solid {color}44;border-radius:12px;
                padding:24px 28px;margin-bottom:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
        <div>
          <div style="font-size:11px;color:{color};letter-spacing:4px;margin-bottom:6px">ENDPOINT RISK</div>
          <div style="font-size:40px;font-weight:900;color:{color};line-height:1">
            {risk} {active_badge}
          </div>
          <div style="margin-top:10px">{mal_badge}</div>
          <div style="margin-top:10px;font-size:13px;color:#718096;display:flex;gap:20px;flex-wrap:wrap">
            <span>Host <strong style="color:#e2e8f0">{report.get("host","—")}</strong></span>
            <span>OS <strong style="color:#e2e8f0">{report.get("os_type","—").upper()}</strong></span>
            <span>Attack <strong style="color:#e2e8f0">{ar.get("attack_type","?")}</strong></span>
            <span>Stage <strong style="color:#e2e8f0">{ar.get("current_stage","?")}</strong></span>
            <span>Dwell <strong style="color:#e2e8f0">{ar.get("dwell_time_estimate","?")}</strong></span>
          </div>
        </div>
        <div style="text-align:right">
          <div style="font-size:10px;color:#4a5568;letter-spacing:3px;margin-bottom:6px">VERDICT</div>
          <div style="font-size:22px;font-weight:900;color:{vcol};border:2px solid {vcol};
                      padding:10px 22px;border-radius:6px">{verdict}</div>
          <div style="margin-top:8px;font-size:11px;color:#718096">{report.get("scan_time","—")}</div>
        </div>
      </div>
    </div>""", unsafe_allow_html=True)

    # Metrics
    m1,m2,m3,m4,m5 = st.columns(5)
    crit_cnt = sum(len([f for f in dr.get("findings",[]) if f.get("severity")=="CRITICAL"]) for dr in domain_rs)
    high_cnt = sum(len([f for f in dr.get("findings",[]) if f.get("severity")=="HIGH"])     for dr in domain_rs)
    total_f  = sum(len(dr.get("findings",[])) for dr in domain_rs)
    m1.metric("Compromise %",      f"{comp}%")
    m2.metric("🦠 Malware Found",  len(mr.get("malware_families",[])))
    m3.metric("Critical Findings", crit_cnt)
    m4.metric("High Findings",     high_cnt)
    m5.metric("Total Findings",    total_f)

    # Executive summary + immediate actions
    el, er = st.columns([3,2])
    with el:
        st.markdown("#### Executive Summary")
        st.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:8px;padding:16px;line-height:1.8;color:#cbd5e0">{report.get("executive_summary","—")}</div>', unsafe_allow_html=True)
    with er:
        st.markdown("#### Immediate Actions")
        for i,a in enumerate(report.get("immediate_actions",[]),1):
            st.markdown(f'<div style="background:#0d0d1a;border:1px solid #1a1a2e;border-radius:6px;padding:10px 14px;margin:4px 0;color:#a0aec0"><strong style="color:#e53e3e">{i}.</strong> {a}</div>', unsafe_allow_html=True)

    st.divider()

    # Tabs for specialised reports
    t1,t2,t3,t4,t5,t6,t7 = st.tabs(["🦠 Malware","⚔ Attack","🌳 Process Tree","🧠 Volatility","🧬 Ghidra","🔍 Domain Findings","🛡 IOCs & Remediation"])

    with t1:
        st.markdown("### Malware Identification")
        render_malware_report(mr)

    with t2:
        st.markdown("### Attack Classification")
        render_attack_report(ar)

    with t3:
        st.markdown("### Process Tree Analysis")
        render_process_tree(ptr)

    with t4:
        st.markdown("### Volatility Memory Forensics")
        render_volatility_report(vr)

    with t5:
        st.markdown("### Ghidra-Assisted Reverse Engineering")
        render_ghidra_report(gr)

    with t6:
        st.markdown("### Domain Findings")
        # Domain risk overview
        cols = st.columns(4)
        for i, dr in enumerate(domain_rs):
            r2 = dr.get("risk_level","UNKNOWN")
            c2 = RISK_C.get(r2,"#718096")
            cnt = len([f for f in dr.get("findings",[]) if f.get("severity") in ("CRITICAL","HIGH")])
            with cols[i%4]:
                st.markdown(f'<div style="background:{c2}11;border:1px solid {c2}44;border-radius:8px;padding:12px;text-align:center;margin-bottom:8px"><div style="font-size:10px;color:#718096;letter-spacing:2px">{dr["domain"].upper()}</div><div style="font-size:18px;font-weight:900;color:{c2};margin:4px 0">{r2}</div><div style="font-size:11px;color:#718096">{cnt} high/crit</div></div>', unsafe_allow_html=True)

        # Risk bar
        domains=[dr["domain"] for dr in domain_rs]
        risks  =[RISK_W.get(dr.get("risk_level","UNKNOWN"),0) for dr in domain_rs]
        colors =[RISK_C.get(dr.get("risk_level","UNKNOWN"),"#718096") for dr in domain_rs]
        fig=go.Figure(go.Bar(x=domains,y=risks,marker_color=colors,
                             text=[dr.get("risk_level","?") for dr in domain_rs],
                             textposition="auto",textfont={"color":"white","size":10}))
        fig.update_layout(paper_bgcolor="#0d0d1a",plot_bgcolor="#0d0d1a",height=180,
                          margin=dict(l=0,r=0,t=8,b=0),
                          xaxis=dict(color="#a0aec0",tickfont={"color":"#a0aec0","size":10}),
                          yaxis=dict(visible=False),showlegend=False)
        st.plotly_chart(fig,use_container_width=True,key="domain_bar")

        sorted_dr = sorted(domain_rs, key=lambda d: RISK_W.get(d.get("risk_level","UNKNOWN"),0), reverse=True)
        for dr in sorted_dr:
            fnds = dr.get("findings",[]); r2=dr.get("risk_level","UNKNOWN")
            with st.expander(f"{dr['domain'].upper()} — {r2} ({len(fnds)} findings)",
                             expanded=r2 in("CRITICAL","HIGH")):
                st.caption(dr.get("summary",""))
                for f in sorted(fnds,key=lambda x:{"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}.get(x.get("severity","INFO"),4)):
                    render_finding(f)
                if not fnds: st.success("No suspicious findings.")
                if dr.get("error"): st.warning(f"⚠ {dr['error']}")

    with t7:
        st.markdown("### IOCs & Remediation")
        iocs = report.get("iocs_found",{})
        all_iocs = {**iocs}
        # Also collect from malware families
        for fam in mr.get("malware_families",[]):
            for k,v in fam.get("iocs",{}).items():
                if k in all_iocs: all_iocs[k] = list(set(all_iocs[k] + v))
                else: all_iocs[k] = v

        if any(all_iocs.get(k) for k in ["ips","domains","hashes","files","registry_keys","mutexes"]):
            cols = st.columns(3)
            ioc_map = [("ips","IPs","#3182ce"),("domains","Domains","#9f7aea"),
                       ("hashes","Hashes","#e53e3e"),("files","Files","#d69e2e"),
                       ("registry_keys","Registry","#dd6b20"),("mutexes","Mutexes","#718096")]
            for i,(k,label,color) in enumerate(ioc_map):
                vals = all_iocs.get(k,[])
                if not vals: continue
                with cols[i%3]:
                    st.markdown(f"**{label}** ({len(vals)})")
                    for v in vals[:8]:
                        st.markdown(f'<div style="font-family:monospace;font-size:11px;color:#a0aec0;word-break:break-all;background:#0d0d1a;padding:4px 8px;border-radius:3px;margin:2px 0;border-left:2px solid {color}">{v}</div>', unsafe_allow_html=True)
        else:
            st.caption("No IOCs extracted")

        rems = report.get("remediation_steps",[])
        if rems:
            st.markdown("### Remediation Steps")
            for i,r in enumerate(rems,1):
                st.markdown(f'<div style="background:#050f05;border:1px solid #38a16944;border-radius:6px;padding:10px 14px;margin:5px 0;color:#a0aec0"><strong style="color:#38a169">{i}.</strong> {r}</div>', unsafe_allow_html=True)

        kf = report.get("key_findings",[])
        if kf:
            st.markdown("### Key Findings")
            for f in kf:
                st.markdown(f'<div style="background:#1a0a0a;border-left:3px solid #e53e3e;padding:8px 12px;margin:4px 0;color:#fca5a5;font-size:13px">⚠ {f}</div>', unsafe_allow_html=True)

    if report.get("error"):
        st.warning(f"⚠ Partial error: {report['error']}")

    with st.expander("📥 Download Full JSON Report"):
        st.download_button("Download JSON", data=json.dumps(report,indent=2),
            file_name=f"endpoint_{report.get('host','host')}_{report.get('scan_time','')[:10]}.json",
            mime="application/json")


# ════════════════════════════════════════════════════════════════════════════════
# PAGE
# ════════════════════════════════════════════════════════════════════════════════

st.markdown("# 🔬 Endpoint Analysis Bot")
st.caption("Deep endpoint forensics · Malware identification · Attack classification · Process tree · Extension of Decision Bot")

for k, v in [("ep_result",None),("ep_ctx",{})]:
    if k not in st.session_state: st.session_state[k] = v

tab_ctx, tab_conn, tab_report = st.tabs(["📡 Decision Bot Context","🔌 Connect & Scan","📋 Analysis Report"])

# ── TAB 1: Decision Bot Context ───────────────────────────────────────────────
with tab_ctx:
    st.markdown("### Paste Decision Bot Output")
    st.caption("After running an alert through the Decision Bot, copy its output here. The Analysis Bot will correlate endpoint findings with the alert to produce more accurate results.")

    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("**Option A — Paste JSON handoff** (from the Bot-2 Handoff section)")
        json_input = st.text_area("Paste Decision Bot JSON handoff", height=200,
            placeholder='{"verdict":"MALICIOUS","confidence_pct":87,"mitre_ttps":["T1059.001"],...}')
        if st.button("Load from JSON"):
            try:
                parsed = json.loads(json_input)
                st.session_state.ep_ctx = parsed
                st.success(f"✓ Context loaded — verdict: {parsed.get('verdict','?')}, {len(parsed.get('mitre_ttps',[]))} TTPs")
            except Exception as e:
                st.error(f"Invalid JSON: {e}")

    with col_b:
        st.markdown("**Option B — Fill manually**")
        verdict    = st.selectbox("Verdict",["","MALICIOUS","SUSPICIOUS","BENIGN","UNKNOWN"])
        conf       = st.slider("Confidence %", 0, 100, 0)
        severity   = st.selectbox("Severity",["","CRITICAL","HIGH","MEDIUM","LOW","INFO"])
        kc_stage   = st.selectbox("Kill chain stage",["","Reconnaissance","Weaponization","Delivery","Exploitation","Installation","C2","Actions on Objectives","Unknown"])
        src_ip     = st.text_input("Suspicious IP",     placeholder="185.220.101.45")
        domain     = st.text_input("Suspicious domain", placeholder="exfil-c2.ru")
        file_hash  = st.text_input("Suspicious hash",   placeholder="44d88612...")
        cmd_line   = st.text_input("Suspicious command",placeholder="powershell -enc ...")
        narrative  = st.text_area("Attack narrative (optional)", height=80)
        ttps_raw   = st.text_input("MITRE TTPs (comma-separated)", placeholder="T1059.001,T1027,T1071.001")

        if st.button("Save manual context"):
            ctx = {k:v for k,v in {
                "verdict":verdict,"confidence_pct":conf,"severity":severity,
                "kill_chain_stage":kc_stage,"src_ip":src_ip,"domain":domain,
                "file_hash":file_hash,"command_line":cmd_line,
                "attack_narrative":narrative,
                "mitre_ttps":[t.strip() for t in ttps_raw.split(",") if t.strip()],
            }.items() if v}
            st.session_state.ep_ctx = ctx
            st.success("✓ Context saved")

    if st.session_state.ep_ctx:
        st.markdown("**Current context:**")
        render_context_panel(st.session_state.ep_ctx)
        if st.button("Clear context"):
            st.session_state.ep_ctx = {}
            st.rerun()


# ── TAB 2: Connect & Scan ─────────────────────────────────────────────────────
with tab_conn:
    st.markdown("### Endpoint Connection")
    if st.session_state.ep_ctx:
        st.info(f"📡 Decision Bot context loaded — analysis will be correlated with: **{st.session_state.ep_ctx.get('verdict','?')}** verdict")

    c1,c2,c3 = st.columns([2,3,1])
    with c1: os_type=st.selectbox("OS Type",["linux","windows","local"])
    with c2: host=st.text_input("Host / IP",placeholder="192.168.1.50")
    with c3: port=st.number_input("Port",value=5985 if os_type=="windows" else 22,min_value=1,max_value=65535)

    username=password=key_path=passphrase=""
    if os_type != "local":
        st.markdown("### Authentication")
        auth_method = "Password"
        if os_type == "linux":
            auth_method = st.radio("Method",["Password","SSH Key"],horizontal=True)
        cu,cp = st.columns(2)
        with cu: username=st.text_input("Username",placeholder="analyst")
        with cp:
            if auth_method == "Password": password=st.text_input("Password",type="password")
            else:
                key_path   = st.text_input("Private key path",placeholder="/home/user/.ssh/id_rsa")
                passphrase = st.text_input("Key passphrase",type="password")
    else:
        st.info("Local mode — analyses the machine running the SOC backend.")

    if st.button("🔗 Test Connection"):
        with st.spinner("Testing…"):
            try:
                r=requests.get(f"{API}/endpoint/test-connection",params={
                    "host":host or "localhost","os_type":os_type,
                    "username":username,"password":password,"port":int(port)},timeout=15)
                res=r.json()
                if res.get("status")=="ok": st.success(f"✓ Connected! `{res.get('output','').strip()[:100]}`")
                else: st.error(f"✗ {res.get('error','Connection failed')}")
            except Exception as e: st.error(f"Request failed: {e}")

    st.divider()
    timeout = st.slider("Per-command timeout (seconds)", 10, 60, 20)
    
    st.markdown("### Quick Analysis Tests")
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if st.button("🦠 Test Malware", use_container_width=True):
            if os_type!="local" and not host:
                st.warning("Enter a host first.")
            else:
                with st.spinner("Testing for malware signatures..."):
                    try:
                        cfg = {"host":host or "localhost","os_type":os_type,"port":int(port),"timeout":timeout}
                        if os_type != "local":
                            cfg["auth"] = "password" if auth_method=="Password" else "key"
                            cfg["username"] = username
                            if auth_method=="Password":
                                cfg["password"] = password
                            else:
                                cfg["key_path"] = key_path
                                cfg["key_passphrase"] = passphrase
                        resp = requests.post(f"{API}/endpoint/scan", json={"endpoint": cfg, "decision_bot_context": None}, timeout=360)
                        resp.raise_for_status()
                        result = resp.json()
                        mal_report = result.get("malware_report", {})
                        if mal_report.get("malware_detected"):
                            st.error(f"🦠 **Malware detected!** {len(mal_report.get('malware_families',[]))} families found")
                        else:
                            st.success("✓ No malware detected")
                    except Exception as e:
                        st.error(f"Test failed: {e}")
    
    with col2:
        if st.button("🔍 Test System Activity", use_container_width=True):
            if os_type!="local" and not host:
                st.warning("Enter a host first.")
            else:
                with st.spinner("Analyzing system activity..."):
                    try:
                        cfg = {"host":host or "localhost","os_type":os_type,"port":int(port),"timeout":timeout}
                        if os_type != "local":
                            cfg["auth"] = "password" if auth_method=="Password" else "key"
                            cfg["username"] = username
                            if auth_method=="Password":
                                cfg["password"] = password
                            else:
                                cfg["key_path"] = key_path
                                cfg["key_passphrase"] = passphrase
                        resp = requests.post(f"{API}/endpoint/scan", json={"endpoint": cfg, "decision_bot_context": None}, timeout=360)
                        resp.raise_for_status()
                        result = resp.json()
                        procs = result.get("process_tree_report", {}).get("process_count", 0)
                        st.info(f"📊 Found **{procs}** processes • Check full scan for details")
                    except Exception as e:
                        st.error(f"Test failed: {e}")
    
    with col3:
        if st.button("⚔️ Test Attack Signs", use_container_width=True):
            if os_type!="local" and not host:
                st.warning("Enter a host first.")
            else:
                with st.spinner("Checking for attack indicators..."):
                    try:
                        cfg = {"host":host or "localhost","os_type":os_type,"port":int(port),"timeout":timeout}
                        if os_type != "local":
                            cfg["auth"] = "password" if auth_method=="Password" else "key"
                            cfg["username"] = username
                            if auth_method=="Password":
                                cfg["password"] = password
                            else:
                                cfg["key_path"] = key_path
                                cfg["key_passphrase"] = passphrase
                        resp = requests.post(f"{API}/endpoint/scan", json={"endpoint": cfg, "decision_bot_context": None}, timeout=360)
                        resp.raise_for_status()
                        result = resp.json()
                        attack_report = result.get("attack_report", {})
                        attack_type = attack_report.get("attack_type", "None")
                        st.info(f"⚔️ Attack Classification: **{attack_type}**")
                    except Exception as e:
                        st.error(f"Test failed: {e}")
    
    with col4:
        if st.button("🌳 Test Process Tree", use_container_width=True):
            if os_type!="local" and not host:
                st.warning("Enter a host first.")
            else:
                with st.spinner("Analyzing process hierarchy..."):
                    try:
                        cfg = {"host":host or "localhost","os_type":os_type,"port":int(port),"timeout":timeout}
                        if os_type != "local":
                            cfg["auth"] = "password" if auth_method=="Password" else "key"
                            cfg["username"] = username
                            if auth_method=="Password":
                                cfg["password"] = password
                            else:
                                cfg["key_path"] = key_path
                                cfg["key_passphrase"] = passphrase
                        resp = requests.post(f"{API}/endpoint/scan", json={"endpoint": cfg, "decision_bot_context": None}, timeout=360)
                        resp.raise_for_status()
                        result = resp.json()
                        chains = result.get("process_tree_report", {}).get("suspicious_chains", [])
                        if chains:
                            st.warning(f"⚠️ Found **{len(chains)}** suspicious process chains")
                        else:
                            st.success("✓ No suspicious process chains detected")
                    except Exception as e:
                        st.error(f"Test failed: {e}")

    st.divider()

    if st.button("🚀 Start Deep Scan", use_container_width=True, type="primary"):
        if os_type!="local" and not host:
            st.warning("Enter a host.")
        else:
            cfg = {"host":host or "localhost","os_type":os_type,"port":int(port),"timeout":timeout}
            
            if os_type != "local":
                cfg["auth"] = "password" if auth_method=="Password" else "key"
                cfg["username"] = username
                if auth_method == "Password" or os_type=="windows":
                    cfg["password"] = password
                else:
                    cfg["key_path"] = key_path
                    cfg["key_passphrase"] = passphrase
            
            payload = {"endpoint": cfg, "decision_bot_context": st.session_state.ep_ctx if st.session_state.ep_ctx else None}

            with st.spinner("Connecting → collecting telemetry → malware analysis → attack classification → process tree → synthesis…  (3–6 min)"):
                try:
                    resp = requests.post(f"{API}/endpoint/scan", json=payload, timeout=360)
                    resp.raise_for_status()
                    st.session_state.ep_result = resp.json()
                    r2 = st.session_state.ep_result
                    mal_count = len(r2.get("malware_report",{}).get("malware_families",[]))
                    st.success(f"✓ Scan complete — Risk: **{r2.get('overall_risk','?')}** | Malware: **{mal_count}** family/families | See Analysis Report tab")
                except requests.Timeout: st.error("Timed out. Backend may still be running — check logs.")
                except Exception as e:   st.error(f"Scan failed: {e}")


# ── TAB 3: Report ─────────────────────────────────────────────────────────────
with tab_report:
    if not st.session_state.ep_result:
        st.info("No scan result yet. Use Connect & Scan tab.")
    else:
        render_report(st.session_state.ep_result)