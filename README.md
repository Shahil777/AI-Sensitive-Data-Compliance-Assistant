# Sensitive Data Detection & Compliance Assistant

An AI-assisted Streamlit prototype that uploads PDF, TXT, or CSV documents, detects sensitive data, classifies risk, generates a compliance/security summary, and answers questions about the uploaded document.

## Features

- Upload PDF, TXT, and CSV files.
- Detect Aadhaar numbers, PAN numbers, email addresses, phone numbers, credit card numbers, bank details, API keys, passwords, employee IDs, and confidential business information.
- Classify documents as Low Risk, Medium Risk, or High Risk.
- Generate compliance observations, security risks, and remediation steps.
- Ask document questions such as:
  - What sensitive data exists in the document?
  - How many email addresses are present?
  - Summarize this document.
  - What compliance risks are identified?
- Mask detected values in the UI.
- Includes CLI support, sample data, tests, and Dockerfile.

## Setup Instructions

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local Streamlit URL shown in the terminal.

To test with the included sample:

```bash
python cli.py sample_data/sample_sensitive.txt
```

To run tests:

```bash
pytest
```

## Architecture Overview

```text
Upload Layer (Streamlit)
        |
        v
Text Extraction (PDF/TXT/CSV)
        |
        v
Sensitive Data Detector (regex + validation + keyword NLP)
        |
        v
Risk Classifier + Compliance Summary
        |
        v
Question Answering Layer + UI Results
```

Main files:

- `app.py`: Streamlit interface.
- `cli.py`: command-line analyzer.
- `src/extractors.py`: PDF, TXT, and CSV text extraction.
- `src/detector.py`: sensitive data detection, masking, and risk signals.
- `src/compliance.py`: compliance summary and document question answering.
- `tests/test_detector.py`: focused automated tests.

## AI/ML Approach Used

This prototype uses a hybrid AI-assisted approach:

1. Deterministic pattern recognition with regular expressions for high-precision identifiers such as PAN, Aadhaar, email, phone, IFSC, credit card numbers, bank details, passwords, API keys, and employee IDs.
2. Validation logic such as Luhn checking for credit card numbers to reduce false positives.
3. Lightweight NLP-style keyword detection for confidential business information such as "internal use only", "trade secret", "salary", "roadmap", and "customer list".
4. Rule-based risk scoring that maps detected entities to Low, Medium, or High Risk.
5. Retrieval-style question answering over the extracted document text and detection results.

The design is intentionally explainable for an internship assessment. In a production version, the summary and Q&A layer can be upgraded with an LLM such as OpenAI, Gemini, or an open-source HuggingFace model while keeping regex detectors as compliance guardrails.

## Risk Classification Logic

- High Risk: multiple high-risk identifiers, or one high-risk identifier plus multiple medium-risk findings.
- Medium Risk: one high-risk finding or multiple medium-risk findings.
- Low Risk: no findings or a small number of medium/low sensitivity findings.

High-risk examples include Aadhaar, PAN, credit card numbers, bank account details, passwords, and API keys.

## Challenges Faced

- Sensitive data appears in many formats, so regex rules must balance recall and false positives.
- Credit card-like numbers can be confused with other long numeric IDs, so Luhn validation is used.
- PDF extraction quality depends on whether the document is text-based or scanned.
- Compliance summaries need to be useful without exposing raw sensitive values, so the UI masks detected data.

## Future Improvements

- Add OCR support for scanned PDFs and images using Tesseract or a cloud OCR API.
- Add LLM-powered summarization and richer Q&A with citations.
- Add vector search/RAG using FAISS or ChromaDB for long documents.
- Support multi-document upload and comparison.
- Add role-based access control and encrypted document storage.
- Add audit logging for uploads, views, and Q&A events.
- Add downloadable redacted PDF/TXT output.
- Deploy on Streamlit Community Cloud, Render, Hugging Face Spaces, or Docker-based hosting.

## Deployment

### Streamlit Community Cloud

1. Push this repository to GitHub.
2. Go to Streamlit Community Cloud.
3. Create a new app from the GitHub repository.
4. Set the main file path to `app.py`.
5. Deploy and use the generated URL as the working prototype deployment link.

### Docker

```bash
docker build -t sensitive-data-assistant .
docker run -p 8501:8501 sensitive-data-assistant
```

## Demo Video Script

1. Open the Streamlit app and show the upload screen.
2. Upload `sample_data/sample_sensitive.txt`.
3. Show the risk classification and compliance summary.
4. Show the detection table with masked sensitive values.
5. Ask: "What sensitive data exists in the document?"
6. Ask: "How many email addresses are present?"
7. Ask: "What compliance risks are identified?"
8. Close by explaining that the app is explainable, extensible, and ready for LLM/RAG upgrades.

