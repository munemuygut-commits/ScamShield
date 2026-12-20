
import re
import json
import html
import ipaddress

from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent

with open(
    BASE_DIR / "data" / "scanner_config.json",
    "r",
    encoding="utf-8"
) as file:

    config = json.load(file)

scam_keywords_v2 = config["keywords"]
risk_scores_v2 = config["risk_scores"]
category_colors_v2 = config["category_colors"]
security_advice_v2 = config["security_advice"]

def extract_urls(message):

    pattern = r'\b(?:https?://|www\.)[^\s<>"\']+'

    urls = re.findall(pattern, message, re.IGNORECASE)

    return [url.rstrip(".,!?;:)]") for url in urls]


def analyse_url(url):

    reasons = []
    score = 0

    # Known URL shortening services
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "shorturl.at",
        "is.gd"
    ]

    # Suspicious URL keywords
    suspicious_words = [
        "verify",
        "login",
        "password",
        "claim",
        "reward",
        "update",
        "banking",
        "otp"
    ]

    # Prepare URL for analysis
    if url.lower().startswith("www."):
        parsed = urlparse("//" + url)
    else:
        parsed = urlparse(url)

    domain = parsed.hostname or ""

    # Check HTTP connection
    if parsed.scheme.lower() == "http":
        reasons.append("Uses HTTP instead of HTTPS")
        score += 1

    # Check shortened URL
    if domain in shorteners:
        reasons.append("Shortened URL")
        score += 2

    # Check IP address
    try:
        ipaddress.ip_address(domain)
        reasons.append("IP address used as domain")
        score += 2

    except ValueError:
        pass

    # Check suspicious URL keywords
    found_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if found_words:
        reasons.append(
            "Suspicious words: " + ", ".join(found_words)
        )
        score += 1

    return {
        "URL": url,
        "Domain": domain,
        "Risk Score": score,
        "Reasons": " | ".join(reasons) if reasons
                   else "No suspicious indicators detected"
    }


def check_context(message, start, end):

    # Extract text surrounding the detected keyword
    before = message[max(0, start - 80):start].lower()
    after = message[end:end + 40].lower()

    # Negative expressions immediately before a keyword
    negative_pattern = (
        r"\b(?:never|do not|don't|avoid|"
        r"you should not|must not)\s+$"
    )

    if re.search(negative_pattern, before):
        return "Security Warning"

    # Educational expressions before a keyword
    educational_pattern = (
        r"\b(?:lecture|lesson|workshop|class|training)"
        r"\s+(?:discusses|covers|explains|about)"
        r"\s+(?:the\s+)?$"
    )

    if (
        re.search(educational_pattern, before)
        and re.match(r"\s+(?:scams?|fraud)\b", after)
    ):
        return "Educational Context"

    return "Suspicious Context"


def detect_keywords_v2(message):

    detected_keywords = []
    ignored_keywords = []

    for category, keywords in scam_keywords_v2.items():

        for keyword in keywords:

            # Allow flexible spacing between words
            pattern = (
                r'\b' +
                r'\s+'.join(
                    re.escape(word)
                    for word in keyword.split()
                ) +
                r'\b'
            )

            matches = re.finditer(
                pattern,
                message,
                re.IGNORECASE
            )

            for match in matches:

                context = check_context(
                    message,
                    match.start(),
                    match.end()
                )

                item = {
                    "Category": category,
                    "Detected Keyword": match.group(),
                    "Context": context,
                    "Start": match.start(),
                    "End": match.end()
                }

                if context == "Suspicious Context":
                    detected_keywords.append(item)

                else:
                    ignored_keywords.append(item)

    return detected_keywords, ignored_keywords


def calculate_risk_v2(detected_keywords):

    total_score = 0

    detected_categories = set()

    for item in detected_keywords:

        category = item["Category"]

        if category not in detected_categories:

            total_score += risk_scores_v2[category]

            detected_categories.add(category)

    return total_score


def analyse_message_v2(message):

    # Improved keyword detection
    detected, ignored = detect_keywords_v2(message)

    # Calculate keyword risk
    keyword_score = calculate_risk_v2(detected)

    # URL detection
    urls = extract_urls(message)

    url_results = []
    url_score = 0

    for url in dict.fromkeys(urls):

        result = analyse_url(url)

        url_results.append(result)

        url_score += result["Risk Score"]

    # Combined risk score
    total_score = keyword_score + url_score

    # Risk classification
    if total_score >= 5:
        risk_level = "High Risk"

    elif total_score >= 3:
        risk_level = "Medium Risk"

    else:
        risk_level = "Low Risk"

    return {

        "Detected Keywords": detected,
        "Ignored Keywords": ignored,
        "Detected URLs": url_results,
        "Keyword Score": keyword_score,
        "URL Score": url_score,
        "Total Score": total_score,
        "Risk Level": risk_level

    }


def highlight_keywords_v2(message, result):

    highlights = []

    # Highlight suspicious keywords
    for item in result["Detected Keywords"]:

        highlights.append({
            "start": item["Start"],
            "end": item["End"],
            "color": category_colors_v2[item["Category"]],
            "label": item["Category"]
        })

    # Highlight ignored keywords
    for item in result["Ignored Keywords"]:

        highlights.append({
            "start": item["Start"],
            "end": item["End"],
            "color": "#BBF7D0",
            "label": item["Context"]
        })

    # Highlight suspicious URLs
    url_pattern = r'\b(?:https?://|www\.)[^\s<>"\']+'

    for match in re.finditer(
        url_pattern, message, re.IGNORECASE
    ):

        url = match.group().rstrip(".,!?;:)]")

        url_result = analyse_url(url)

        if url_result["Risk Score"] > 0:

            highlights.append({
                "start": match.start(),
                "end": match.start() + len(url),
                "color": "#FF8080",
                "label": "Suspicious URL"
            })

    # Sort highlights by text position
    highlights.sort(
        key=lambda x: (x["start"], -x["end"])
    )

    highlighted_text = ""
    last_index = 0

    for item in highlights:

        start = item["start"]
        end = item["end"]

        if start < last_index:
            continue

        highlighted_text += html.escape(
            message[last_index:start]
        )

        text = html.escape(message[start:end])

        color = item["color"]
        label = html.escape(item["label"])

        highlighted_text += (
            f'<span style="background-color:{color};'
            f'color:#111827; padding:3px 5px;'
            f'border-radius:5px; font-weight:bold;" '
            f'title="{label}">{text}</span>'
        )

        last_index = end

    highlighted_text += html.escape(
        message[last_index:]
    )

    return highlighted_text


def generate_recommendations_v2(result):

    recommendations = []

    detected_categories = set()

    for item in result["Detected Keywords"]:

        category = item["Category"]

        if category not in detected_categories:

            recommendations.append({
                "Category": category,
                "Recommendation": security_advice_v2[category]
            })

            detected_categories.add(category)

    # Suspicious URL recommendation

    if result["URL Score"] > 0:

        recommendations.append({
            "Category": "Suspicious URL",
            "Recommendation":
                security_advice_v2["Suspicious URL"]
        })

    # Context-aware information

    if result["Ignored Keywords"]:

        recommendations.append({
            "Category": "Context Awareness",
            "Recommendation":
                "Some keywords appear within security warnings "
                "or educational content. Verify the complete "
                "message before taking action."
        })

    # General safety advice

    if not recommendations:

        recommendations.append({
            "Category": "General Safety",
            "Recommendation":
                "No known scam indicators were detected. "
                "Remain cautious when receiving unfamiliar messages."
        })

    return recommendations


def explain_risk(risk_level):

    explanations = {

        "Low Risk":
        "The message contains few or no recognised scam "
        "indicators. However, its authenticity cannot be guaranteed.",

        "Medium Risk":
        "The message contains suspicious indicators. "
        "Verify the sender and message independently "
        "before taking any action.",

        "High Risk":
        "The message contains strong or multiple scam indicators. "
        "Avoid clicking links, sharing personal information "
        "or making payments."
    }

    return explanations.get(
        risk_level,
        "Unable to determine risk."
    )


