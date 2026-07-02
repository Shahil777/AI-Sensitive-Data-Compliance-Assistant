from __future__ import annotations

import argparse
import io
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


try:
    import pandas as pd
except ImportError:
    pd = None


@dataclass(frozen=True)
class Finding:
    category: str
    value: str
    masked_value: str
    risk: str
    confidence: float
    context: str


PATTERNS = {
    "Aadhaar Number": (r"\b(?:\d{4}[\s-]?){2}\d{4}\b", "High", 0.94),
    "PAN Number": (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "High", 0.96),
    "Email Address": (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "Medium", 0.97),
    "Phone Number": (r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)", "Medium", 0.90),
    "Credit Card Number": (r"\b(?:\d[ -]*?){13,19}\b", "High", 0.82),
    "IFSC Code": (r"\b[A-Z]{4}0[A-Z0-9]{6}\b", "High", 0.94),
    "Bank Account Number": (
        r"\b(?:account|acct|a/c|bank account)\s*(?:no\.?|number|#)?\s*[:\-]?\s*\d{9,18}\b",
        "High",
        0.88,
    ),
    "API Key": (
        r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer)\s*[:=]\s*[A-Za-z0-9_\-\.]{16,}\b",
        "High",
        0.91,
    ),
    "Password": (r"\b(?:password|passwd|pwd)\s*[:=]\s*\S{6,}\b", "High", 0.89),
    "Employee ID": (r"\b(?:emp(?:loyee)?[\s_-]?id|staff[\s_-]?id)\s*[:\-]?\s*[A-Z]{0,4}\d{3,8}\b", "Medium", 0.86),
}


CONFIDENTIAL_TERMS = [
    "confidential",
    "proprietary",
    "internal use only",
    "trade secret",
    "nda",
    "merger",
    "acquisition",
    "salary",
    "financial forecast",
    "customer list",
    "source code",
    "roadmap",
]


SAMPLE_TEXT = """Confidential employee onboarding file.

Employee ID: EMP1023
Name: Riya Sharma
Email: riya.sharma@example.com
Phone: +91 9876543210
PAN: ABCDE1234F
Aadhaar: 1234 5678 9012
Bank account number: 123456789012
IFSC: HDFC0001234
API_KEY=sk_test_51Mabcdefghijk987654321
Password: Test@12345

This document contains internal use only salary and roadmap information.
"""


def extract_text(file_bytes: bytes, filename: str) -> str:
    """Extract text from TXT, CSV, or PDF files."""
    suffix = Path(filename).suffix.lower()
    if suffix == ".txt":
        return file_bytes.decode("utf-8", errors="ignore")
    if suffix == ".csv":
        if pd is None:
            raise RuntimeError("CSV support requires pandas. Install it with: pip install pandas")
        df = pd.read_csv(io.BytesIO(file_bytes))
        rows = [" | ".join(map(str, df.columns))]
        rows.extend(" | ".join(map(str, row)) for row in df.fillna("").values.tolist())
        return "\n".join(rows)
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError as exc:
            raise RuntimeError("PDF support requires pypdf. Install it with: pip install pypdf") from exc
        reader = PdfReader(io.BytesIO(file_bytes))
        return "\n".join(page.extract_text() or "" for page in reader.pages).strip()
    raise ValueError("Only PDF, TXT, and CSV files are supported.")


def analyze_text(text: str) -> list[Finding]:
    findings = []
    seen = set()

    for category, (pattern, risk, confidence) in PATTERNS.items():
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            value = match.group(0).strip()
            if category == "Credit Card Number" and not looks_like_card(value):
                continue
            key = (category, normalize(value).lower())
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    category=category,
                    value=value,
                    masked_value=mask_value(value),
                    risk=risk,
                    confidence=confidence,
                    context=context(text, match.start(), match.end()),
                )
            )

    for term in CONFIDENTIAL_TERMS:
        for match in re.finditer(re.escape(term), text, flags=re.IGNORECASE):
            key = ("Confidential Business Information", match.group(0).lower())
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    category="Confidential Business Information",
                    value=match.group(0),
                    masked_value=match.group(0),
                    risk="Medium",
                    confidence=0.76,
                    context=context(text, match.start(), match.end()),
                )
            )

    return sorted(findings, key=lambda item: risk_weight(item.risk), reverse=True)


def classify_risk(findings: list[Finding]) -> str:
    high = sum(1 for item in findings if item.risk == "High")
    medium = sum(1 for item in findings if item.risk == "Medium")
    if high >= 2 or (high == 1 and medium >= 2):
        return "High Risk"
    if high == 1 or medium >= 2:
        return "Medium Risk"
    return "Low Risk"


def build_summary(text: str, findings: list[Finding]) -> dict:
    counts = category_counts(findings)
    risk = classify_risk(findings)

    observations = []
    if findings:
        observations.append(f"Detected {len(findings)} sensitive item(s) across {len(counts)} category/categories.")
    else:
        observations.append("No direct sensitive data patterns were detected.")

    high_categories = sorted({item.category for item in findings if item.risk == "High"})
    medium_categories = sorted({item.category for item in findings if item.risk == "Medium"})
    if high_categories:
        observations.append("High-risk identifiers found: " + ", ".join(high_categories) + ".")
    if medium_categories:
        observations.append("Medium-risk information found: " + ", ".join(medium_categories) + ".")

    risks = []
    if any(item.category in {"Aadhaar Number", "PAN Number"} for item in findings):
        risks.append("Indian personal identifiers may create privacy and KYC compliance exposure.")
    if any(item.category in {"Credit Card Number", "Bank Account Number", "IFSC Code"} for item in findings):
        risks.append("Financial data requires strict access control, encryption, and redaction.")
    if any(item.category in {"Password", "API Key"} for item in findings):
        risks.append("Exposed credentials can cause account compromise and should be rotated.")
    if any(item.category == "Confidential Business Information" for item in findings):
        risks.append("Confidential business information should be limited to authorized users.")
    if not risks:
        risks.append("Residual risk remains because unusual formats or scanned images may be missed.")

    remediation = [
        "Mask or redact sensitive values before sharing.",
        "Restrict access using least-privilege permissions.",
        "Encrypt uploaded files and extracted text.",
        "Log document access for audit review.",
    ]
    if any(item.category in {"Password", "API Key"} for item in findings):
        remediation.insert(0, "Rotate exposed passwords, API keys, and access tokens.")
    if risk == "High Risk":
        remediation.insert(0, "Treat this document as restricted and block external sharing until reviewed.")

    return {
        "risk_level": risk,
        "counts": counts,
        "observations": observations,
        "security_risks": risks,
        "remediation": remediation,
        "word_count": len(text.split()),
    }


def answer_question(question: str, text: str, findings: list[Finding], summary: dict) -> str:
    q = question.lower().strip()
    counts = summary["counts"]

    if "sensitive" in q or "exists" in q or "detected" in q:
        if not findings:
            return "No sensitive data was detected."
        return "Detected sensitive data includes " + "; ".join(f"{k}: {v}" for k, v in counts.items()) + "."
    if "how many" in q or "count" in q:
        for category, count in counts.items():
            if any(token in q for token in category.lower().split()):
                return f"{count} {category.lower()} item(s) were detected."
        return f"{len(findings)} total sensitive item(s) were detected."
    if "email" in q:
        return f"{counts.get('Email Address', 0)} email address(es) were detected."
    if "risk" in q or "compliance" in q:
        return f"Overall classification: {summary['risk_level']}. " + " ".join(summary["security_risks"])
    if "remediation" in q or "fix" in q:
        return "Recommended steps: " + " ".join(summary["remediation"])
    if "summarize" in q or "summary" in q:
        sentences = [part.strip() for part in text.replace("\n", " ").split(".") if part.strip()]
        preview = ". ".join(sentences[:3])
        return f"{preview}. Overall risk is {summary['risk_level']}."
    return "I can answer questions about sensitive data, counts, summary, compliance risks, and remediation."


def print_report(text: str) -> None:
    findings = analyze_text(text)
    summary = build_summary(text, findings)

    print("=" * 72)
    print("SENSITIVE DATA DETECTION & COMPLIANCE ASSISTANT")
    print("=" * 72)
    print(f"Overall Risk Level: {summary['risk_level']}")
    print(f"Words Analyzed: {summary['word_count']}")
    print(f"Sensitive Items Found: {len(findings)}")
    print()

    print("Category Counts:")
    for category, count in summary["counts"].items():
        print(f"  - {category}: {count}")
    print()

    print("Detected Sensitive Data:")
    for index, item in enumerate(findings, start=1):
        print(f"  {index}. {item.category} | Risk: {item.risk} | Masked: {item.masked_value}")
        print(f"     Context: {item.context}")
    print()

    print("Compliance Observations:")
    for item in summary["observations"]:
        print(f"  - {item}")
    print()

    print("Security Risks:")
    for item in summary["security_risks"]:
        print(f"  - {item}")
    print()

    print("Suggested Remediation:")
    for item in summary["remediation"]:
        print(f"  - {item}")
    print()

    questions = [
        "What sensitive data exists in the document?",
        "How many email addresses are present?",
        "Summarize this document.",
        "What compliance risks are identified?",
    ]
    print("Question Answering Demo:")
    for question in questions:
        print(f"Q: {question}")
        print(f"A: {answer_question(question, text, findings, summary)}")
    print("=" * 72)


def category_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(item.category for item in findings)
    return dict(sorted(counts.items()))


def mask_value(value: str) -> str:
    visible = [char for char in value if char.isalnum()]
    if len(visible) <= 4:
        return "*" * len(value)
    keep_start = 2 if "@" not in value else 1
    keep_end = 4 if len(visible) > 8 else 2
    result = []
    remaining_visible = len(visible)
    shown_start = 0
    for char in value:
        if not char.isalnum():
            result.append(char)
            continue
        if shown_start < keep_start:
            result.append(char)
            shown_start += 1
        elif remaining_visible <= keep_end:
            result.append(char)
        else:
            result.append("*")
        remaining_visible -= 1
    return "".join(result)


def context(text: str, start: int, end: int, window: int = 65) -> str:
    snippet = text[max(0, start - window) : min(len(text), end + window)]
    return re.sub(r"\s+", " ", snippet).strip()


def normalize(value: str) -> str:
    return re.sub(r"[\s-]", "", value)


def looks_like_card(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return 13 <= len(digits) <= 19 and luhn_check(digits)


def luhn_check(digits: str) -> bool:
    total = 0
    for index, char in enumerate(digits[::-1]):
        number = int(char)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return math.fmod(total, 10) == 0


def risk_weight(risk: str) -> int:
    return {"High": 3, "Medium": 2, "Low": 1}.get(risk, 0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sensitive Data Detection & Compliance Assistant")
    parser.add_argument("--file", help="Optional path to PDF, TXT, or CSV file")
    args = parser.parse_args()

    if args.file:
        path = Path(args.file)
        text = extract_text(path.read_bytes(), path.name)
    else:
        text = SAMPLE_TEXT
    print_report(text)


if __name__ == "__main__":
    main()
