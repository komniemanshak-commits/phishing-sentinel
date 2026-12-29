import json
import os

from pydantic import BaseModel, Field


# Shared JSON blueprint (both Gemini and Ollama must match this exact shape)
class RedFlag(BaseModel):
    phrase: str = Field(description="Short exact quote copied verbatim from the email.")
    tactic: str = Field(description="Urgency, Fear, Authority, Greed, Secrecy, or Spoofing.")
    reason: str = Field(description="One plain-English sentence explaining why this is risky.")


class ThreatAnalysis(BaseModel):
    verdict: str = Field(description="One of: Safe, Suspicious, Likely Phishing, Critical Threat.")
    ai_risk_adjustment: int = Field(
        description="Integer from -20 (likely safe false alarm) to 40 (subtle scam missed by rules)."
    )
    summary: str = Field(description="Two-sentence analyst summary of the attacker's intent.")
    tactics: list[str] = Field(description="Short labels of psychological tactics detected.")
    red_flags: list[RedFlag] = Field(description="Up to 5 exact suspicious quotes with reasons.")
    recommended_action: str = Field(description="One concrete next step for the user.")


def _build_prompt(sender: str, reply_to: str, subject: str, body: str, scan_result: dict) -> str:
    findings_json = json.dumps(scan_result["findings"], indent=2)
    return f"""You are a cybersecurity analyst dissecting a potentially malicious email.
Combine the email below with the rule-based firewall findings.
Explain how an attacker might be manipulating the reader psychologically.
Copy verbatim short quotes into red_flags[].phrase.
Return ONLY valid JSON matching the requested schema.

From: {sender or '(missing)'}
Reply-To: {reply_to or '(missing)'}
Subject: {subject or '(missing)'}

Rule-based findings (baseline score {scan_result['score']}/100):
{findings_json}

Email body:
{body}
"""


def analyze_with_gemini(
    sender: str,
    reply_to: str,
    subject: str,
    body: str,
    scan_result: dict,
    model_name: str = "gemini-3.5-flash-lite",
    api_key: str = "",
) -> ThreatAnalysis:
    from google import genai

    key = api_key.strip() or os.getenv("GEMINI_API_KEY", "").strip()
    if not key:
        raise ValueError("Missing GEMINI_API_KEY. Add it to .env or paste it in the sidebar.")

    client = genai.Client(api_key=key)
    interaction = client.interactions.create(
        model=model_name,
        input=_build_prompt(sender, reply_to, subject, body, scan_result),
        store=False,  # stateless: don't save interactions server-side
        response_format={
            "type": "text",
            "mime_type": "application/json",
            "schema": ThreatAnalysis.model_json_schema(),
        },
    )
    return ThreatAnalysis.model_validate_json(interaction.output_text)


def analyze_with_ollama(
    sender: str,
    reply_to: str,
    subject: str,
    body: str,
    scan_result: dict,
    model_name: str = "llama3.2:3b",
) -> ThreatAnalysis:
    import ollama  # imported only if user selects local Ollama mode

    response = ollama.chat(
        model=model_name,
        messages=[{"role": "user", "content": _build_prompt(sender, reply_to, subject, body, scan_result)}],
        format=ThreatAnalysis.model_json_schema(),
        options={"temperature": 0},
    )
    return ThreatAnalysis.model_validate_json(response.message.content)


def combine_score(rule_score: int, analysis: ThreatAnalysis) -> int:
    # Clamp in Python rather than putting min/max rules in the JSON schema
    adj = max(-20, min(40, analysis.ai_risk_adjustment))
    return max(0, min(100, rule_score + adj))