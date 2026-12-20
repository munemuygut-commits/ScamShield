"""ScamShield • run beside scanner.py with python -m streamlit run app.py"""
from pathlib import Path
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import scanner as engine

DATA = Path(__file__).resolve().parent / "data"
RULES = engine.scam_keywords_v2
POINTS = engine.risk_scores_v2
ADVICE = engine.security_advice_v2
SAMPLES = {
    "Account alert": "Your KYC BLOCKED. Please share your OTP immediately.",
    "Four triggers": "KYC BLOCKED. Please share OTP.\nLottery winner! Provide your 20-digit SIM number.",
    "Safety reminder": "Never share your OTP with anyone.",
    "Delivery email": "Subject: Parcel on hold\nUnpaid delivery fee. Click here: http://192.0.2.10/verify",
}
st.set_page_config(page_title="ScamShield | PRJ-16", page_icon="🛡️", layout="wide")
st.html("""<style>
.block-container{max-width:1120px;padding-top:4rem}
.ss-banner{background:linear-gradient(105deg,#10223b,#124957);color:white;padding:24px 28px;border-radius:18px;margin-bottom:18px}
.ss-banner small{color:#83e4d5;letter-spacing:2px;font-weight:700}
.ss-banner h2{color:white;padding:6px 0;font-size:1.85rem}
.ss-message{white-space:pre-wrap;overflow-wrap:anywhere;line-height:2.2;padding:18px;background:#f1f5f9;color:#112844;border-radius:12px}
button[kind=primary]{background:#08796e;border-color:#08796e;color:white}
</style>""")

def banner(title, description):
    st.html(f'<div class="ss-banner"><small>SCAMSHIELD &nbsp; / &nbsp; PRJ-16</small><h2>{title}</h2>{description}</div>')

def load_text(value):
    st.session_state["draft"] = value

def scanner_page():
    banner("Message scanner", "Check a fictional SMS or email for scam phrases and suspicious links.")
    st.caption("Try a sample or paste dummy text. Leave out personal details, passwords and real OTPs.")
    for col, (label, sample) in zip(st.columns(4), SAMPLES.items()):
        col.button(label, on_click=load_text, args=(sample,), width="stretch")
    message = st.text_area("SMS or email", key="draft", height=155, max_chars=10000,
                           placeholder="Paste a sample message here…")
    left, right = st.columns([3, 1])
    scan = left.button("Scan message", type="primary", width="stretch")
    right.button("Clear", on_click=load_text, args=("",), width="stretch")
    st.caption("Low 0–2   ·   Medium 3–4   ·   High 5+   •   Scores are rule points, not probabilities.")
    if not scan:
        return
    if not message.strip():
        st.warning("Enter a message or select an example first.")
        return
    try:
        result = engine.analyse_message_v2(message)
        marked = engine.highlight_keywords_v2(message, result)
    except ValueError:
        st.error("A URL could not be parsed. This scan is incomplete. Check the sample text.")
        return
    level = result["Risk Level"]
    alert = {"High Risk": st.error, "Medium Risk": st.warning, "Low Risk": st.info}
    alert[level](f'**{level} · {result["Total Score"]} points**  —  {engine.explain_risk(level)}')
    st.subheader("Highlighted message")
    # The notebook highlighter escapes the original text before adding spans.
    st.html(f'<div class="ss-message">{marked}</div>')
    st.caption("Green marks phrases excluded by context. Other colours identify triggers or flagged URLs.")
    hits = result["Detected Keywords"]
    ignored = result["Ignored Keywords"]
    urls = result["Detected URLs"]
    for col, (name, value) in zip(st.columns(4), [
        ("Scored matches", len(hits)), ("Excluded", len(ignored)),
        ("Keyword points", result["Keyword Score"]), ("URL points", result["URL Score"])]):
        col.metric(name, value, border=True)
    if hits or ignored:
        st.subheader("Why these phrases matched")
        st.dataframe(pd.DataFrame(hits + ignored)[["Detected Keyword", "Category", "Context"]],
                     hide_index=True, width="stretch")
        st.caption("Each category scores once, even when several phrases match.")
    if urls:
        st.subheader("URL checks")
        st.dataframe(pd.DataFrame(urls), hide_index=True, width="stretch")
        st.caption("Links are checked as text only. The app never visits them.")
    st.subheader("What to do next")
    for item in engine.generate_recommendations_v2(result):
        st.write(f'**{item["Category"]}**  ·  {item["Recommendation"]}')

def performance():
    banner("Performance dashboard", "Compare both rule sets on the same fictional messages.")
    try:
        metrics = pd.read_csv(DATA / "independent_comparison.csv", index_col=0)
        rows = pd.read_csv(DATA / "independent_results.csv")
        dev = pd.read_csv(DATA / "version_comparison.csv")
    except (OSError, ValueError):
        st.error("Check the exported CSV files in Application/data and rerun Cell 73.")
        return
    st.subheader(f"Additional test set · {len(rows)} messages")
    names = ["Accuracy", "Precision", "Recall", "F1-Score"]
    for col, name in zip(st.columns(4), names):
        a, b = metrics.loc[name + " (%)", ["Version 1", "Version 2"]]
        col.metric("V2 " + name, f"{b:.2f}%", f"{b-a:+.2f} pp", border=True)
    st.caption("Changes are percentage points relative to Version 1. Medium and High count as scam predictions.")
    left, right = st.columns([3, 2])
    chart = go.Figure()
    for version, color in [("Version 1", "#6485AF"), ("Version 2", "#099586")]:
        chart.add_bar(name=version, x=names, marker_color=color,
                      y=[metrics.at[n + " (%)", version] for n in names], texttemplate="%{y:.1f}%")
    chart.update_layout(height=330, yaxis_range=[0, 105], legend_orientation="h",
                        margin=dict(t=15,b=10,l=5,r=5))
    left.plotly_chart(chart, width="stretch")
    v = metrics["Version 2"]
    matrix = [[v["True Positive"], v["False Negative"]], [v["False Positive"], v["True Negative"]]]
    labels = ["Scam", "Legitimate"]
    heat = go.Figure(go.Heatmap(z=matrix, x=labels, y=labels, texttemplate="%{z}",
                                colorscale="Teal", showscale=False, xgap=4, ygap=4))
    heat.update_layout(title="V2 confusion matrix", xaxis_title="Predicted", yaxis_title="Actual",
                       yaxis_autorange="reversed", height=330, margin=dict(t=55,b=5,l=5,r=5))
    right.plotly_chart(heat, width="stretch")
    st.subheader("Review individual predictions")
    if st.checkbox("Only show V2 errors", value=True):
        rows = rows[rows["V2 Status"] == "Fail"]
    st.dataframe(rows, hide_index=True, width="stretch")
    with st.expander("Development set and detailed scores"):
        st.write("The original 30 examples guided rule changes. Their scores may overstate performance on new messages.")
        st.dataframe(dev, hide_index=True)
        st.write("Additional test set")
        st.dataframe(metrics)
    st.caption("Both sets are small and synthetic. These scores cannot establish real-world accuracy.")

def knowledge():
    banner("Scam knowledge base", f"{len(RULES)} categories · {sum(map(len, RULES.values()))} phrases")
    query = st.text_input("Find a category or phrase", placeholder="Try OTP or parcel").strip().lower()
    found = False
    for category, words in RULES.items():
        if query and not any(query in x.lower() for x in [category] + words):
            continue
        found = True
        with st.expander(f"{category}  ·  {POINTS[category]} pts", expanded=bool(query)):
            st.write("  ·  ".join(words))
            st.info(ADVICE[category])
    if not found:
        st.info("No matching rule. Try a shorter search.")

def safety():
    banner("Safety guidelines", "Pause before sharing information, opening a link or making a payment.")
    st.subheader("Verify the sender")
    st.write("Open the official app yourself or call a number from your bank card. Avoid using contact details in the message.")
    choice = st.selectbox("Choose a concern", list(ADVICE))
    st.info(ADVICE[choice])
    st.subheader("If you already responded")
    st.write("Contact the bank or service provider immediately if you shared a code or sent money. Change exposed passwords through the official service and review recent account activity.")

def about():
    banner("About ScamShield", "CCS2263 · Cybersecurity Systems · Individual project")
    st.subheader("PRJ-16 Scam SMS and phishing message keyword detector")
    st.write("The scanner helps users identify risky wording in pasted SMS and email text. Python rules match phrases, check nearby words and inspect URL text. Each active category scores once. Distinct URLs can add extra points.")
    st.write("A local run processes text on your computer. The app does not save scans to the test files.")
    st.warning("Rules may miss paraphrases, unfamiliar languages and disguised links. Context checks can also exclude a genuine threat. A low score cannot verify a sender.")
    st.caption("Assigned reading • Cyber Security Awareness eBook, Section 2, pp. 5–6, 12 and 14.")

pages = {"Message Scanner": scanner_page, "Performance Dashboard": performance,
         "Scam Knowledge Base": knowledge, "Safety Guidelines": safety, "About": about}
with st.sidebar:
    st.title("🛡️ ScamShield")
    st.caption("SMS & EMAIL SECURITY   /   V2")
    selected = st.radio("Navigation", list(pages))
    st.divider()
    st.caption("CCS2263  ·  PRJ-16\n\nUse fictional messages only.")
pages[selected]()
