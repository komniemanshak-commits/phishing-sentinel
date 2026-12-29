import html
import json
import re

import streamlit as st
from dotenv import load_dotenv

from ai_engine import analyze_with_gemini, analyze_with_ollama, combine_score
from firewall import scan_email

load_dotenv()

st.set_page_config(page_title="SENTINEL // Email Firewall", page_icon="🛡️", layout="wide")


def load_sample(sender: str, reply_to: str, subject: str, body: str):
    st.session_state.sender = sender
    st.session_state.reply_to = reply_to
    st.session_state.subject = subject
    st.session_state.body = body


def highlight_text(raw_text: str, phrases: list[str]) -> str:
    safe = html.escape(raw_text)
    if not phrases:
        return safe
    ordered = sorted({html.escape(p.strip()) for p in phrases if p.strip()}, key=len, reverse=True)
    if not ordered:
        return safe
    pattern = re.compile("|".join(re.escape(p) for p in ordered), re.IGNORECASE)
    return pattern.sub(
        lambda m: f"<mark style='background:#ef444455;color:#fff;padding:0 3px;border-radius:3px'>{m.group(0)}</mark>",
        safe,
    )


if "body" not in st.session_state:
    load_sample(
        "security@paypa1-alert.xyz",
        "verify-desk@gmail.com",
        "URGENT: Your account will be suspended",
        "Unauthorized access detected.\nVerify your account within 24 hours or face legal action:\nhttp://paypa1-check.xyz/login",
    )

st.title("🛡️ SENTINEL // Threat Dossier")
st.caption("Hybrid email firewall: deterministic spoofing rules + structured AI social-engineering analysis.")

with st.sidebar:
    st.subheader("AI Reasoning Engine")
    mode = st.radio(
        "Mode",
        ["Rules Only (Offline)", "Gemini API (Free Tier)", "Ollama (100% Local)"],
    )

    model_name = ""
    api_key = ""
    if mode == "Gemini API (Free Tier)":
        model_name = st.selectbox("Model", ["gemini-3.5-flash-lite", "gemini-4-hydrogen"])
        api_key = st.text_input("GEMINI_API_KEY (optional if in .env)", type="password")
        st.caption("Free tier: test with fake/sample emails only.")
    elif mode == "Ollama (100% Local)":
        model_name = st.text_input("Local model tag", value="llama3.2:3b")
        st.caption("Requires local Ollama running (`pip install ollama`). Cloud Ollama models don't support structured outputs.")

    st.divider()
    st.subheader("Quick Samples")
    st.button(
        "PayPal Phish",
        on_click=load_sample,
        args=(
            "security@paypa1-alert.xyz",
            "verify-desk@gmail.com",
            "URGENT: Your account will be suspended",
            "Unauthorized access detected.\nVerify your account within 24 hours or face legal action:\nhttp://paypa1-check.xyz/login",
        ),
    )
    st.button(
        "Subtle CEO Pretext",
        on_click=load_sample,
        args=(
            "david.miller@company-ops.com",
            "d.miller.personal@gmail.com",
            "Quick favor between calls",
            "Hey, I'm stepping into a board session and can't take calls right now. Are you free at your desk to pick up something quick for a client surprise before 3pm? Just reply here first.",
        ),
    )
    st.button(
        "Safe Team Email",
        on_click=load_sample,
        args=(
            "maya@acme-engineering.com",
            "maya@acme-engineering.com",
            "Notes from standup",
            "API docs are updated in the repo. QA starts Thursday afternoon — ping me on Slack if anything shifts.",
        ),
    )

left, right = st.columns(2, gap="large")

with left:
    st.subheader("Incoming Email")
    sender = st.text_input("From", key="sender")
    reply_to = st.text_input("Reply-To (optional)", key="reply_to")
    subject = st.text_input("Subject", key="subject")
    body = st.text_area("Body", height=230, key="body")

    if st.button("Analyze Threat", type="primary"):
        with st.spinner("Scanning headers, links, and manipulation cues..."):
            rule_res = scan_email(body, subject, sender, reply_to)
            ai_data = None
            ai_error = None

            if mode == "Gemini API (Free Tier)":
                try:
                    ai_data = analyze_with_gemini(
                        sender, reply_to, subject, body, rule_res,
                        model_name=model_name, api_key=api_key,
                    ).model_dump()
                except Exception as exc:
                    ai_error = f"Gemini failed ({exc}). Showing rule-based results."
            elif mode == "Ollama (100% Local)":
                try:
                    ai_data = analyze_with_ollama(
                        sender, reply_to, subject, body, rule_res,
                        model_name=model_name,
                    ).model_dump()
                except Exception as exc:
                    ai_error = f"Ollama failed ({exc}). Is Ollama running locally?"

            if ai_data:
                adj = max(-20, min(40, ai_data["ai_risk_adjustment"]))
                final_score = max(0, min(100, rule_res["score"] + adj))
                verdict = ai_data["verdict"].upper()
            else:
                adj = 0
                final_score = rule_res["score"]
                verdict = rule_res["verdict"]

            st.session_state.dossier = {
                "engine": mode if ai_data else "Rules Only",
                "ai_error": ai_error,
                "rule_score": rule_res["score"],
                "ai_adjustment": adj,
                "final_score": final_score,
                "verdict": verdict,
                "rules": rule_res,
                "ai": ai_data,
                "body": body,
            }

with right:
    st.subheader("Threat Dossier")
    dossier = st.session_state.get("dossier")

    if not dossier:
        st.info("Pick a sample on the left and click **Analyze Threat**.")
    else:
        if dossier["ai_error"]:
            st.warning(dossier["ai_error"])

        c1, c2 = st.columns(2)
        c1.metric(
            "Risk Score",
            f"{dossier['final_score']} / 100",
            delta=f"AI {dossier['ai_adjustment']:+d}" if dossier["ai"] else None,
        )
        c2.metric("Verdict", dossier["verdict"])
        st.progress(dossier["final_score"] / 100)

        ai = dossier["ai"]
        rules = dossier["rules"]
        phrases = list(rules["matched"])

        if ai:
            st.markdown(f"**Analyst Summary:** {ai['summary']}")
            st.markdown("**Psychological Tactics:** " + " · ".join(f"`{t}`" for t in ai["tactics"]))
            st.markdown("**AI Red Flags**")
            for rf in ai["red_flags"]:
                phrases.append(rf["phrase"])
                st.write(f"- **`{rf['tactic']}`** — \"{rf['phrase']}\" → {rf['reason']}")
            st.info(f"**Recommended Action:** {ai['recommended_action']}")

        st.markdown("**Firewall Rule Log**")
        if not rules["findings"]:
            st.success("Zero deterministic rule flags.")
        for f in rules["findings"]:
            st.write(f"- **+{f['points']} pts · {f['rule']}:** {f['detail']}")

        st.markdown("**Annotated Body**")
        marked = highlight_text(dossier["body"], phrases)
        st.markdown(
            f"<div style='white-space:pre-wrap;padding:12px;border:1px solid #1f2937;border-radius:8px;background:#111827'>{marked}</div>",
            unsafe_allow_html=True,
        )

        st.download_button(
            "Export Dossier (.json)",
            data=json.dumps(dossier, indent=2),
            file_name="threat_dossier.json",
            mime="application/json",
        )