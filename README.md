# 🛡️ PhishGuard AI
### Intelligent Phishing Email Detection and Analysis System

PhishGuard AI is an AI-assisted email security application that helps users inspect suspicious emails, identify common phishing indicators, assess potential risk and understand findings through plain-language explanations.

Built with **Python, Streamlit and Groq API**, the application combines transparent rule-based checks with an LLM-generated threat explanation.

---

## Overview

Phishing remains a common technique for credential theft, financial fraud and social engineering. PhishGuard AI provides a simple analysis workflow: submit an email, inspect its available indicators, review a risk assessment and understand recommended precautions.

> **Project status:** Hackathon MVP. Risk assessments are heuristic and advisory. They are not a guarantee that an email is malicious or safe.

## Core Features

| # | Feature | Description |
|---|---|---|
| 1 | Email Submission | Paste email content or upload an `.eml` file. |
| 2 | Email Header Analysis | Extract sender, Reply-To and available authentication results. |
| 3 | Suspicious URL Detection | Extract URLs and flag selected suspicious characteristics. |
| 4 | Phishing Pattern Detection | Identify urgency, account threats, credential requests and related language. |
| 5 | Risk Scoring | Produce a 0–100 heuristic score and Low, Medium, High or Critical classification. |
| 6 | AI Threat Explanation | Use Groq-hosted LLM inference to explain the supplied evidence. |
| 7 | Security Recommendations | Present practical steps based on the analysis. |
| 8 | Results Dashboard | Display the score, findings, extracted URLs and explanation. |
| 9 | Email History | Store and retrieve previous analysis reports. |

## Technology Stack

- **Language:** Python
- **Web interface:** Streamlit
- **AI inference:** Groq API
- **Model:** Configurable through `GROQ_MODEL`
- **Database layer:** SQLAlchemy
- **Local database:** SQLite
- **Optional hosted database:** PostgreSQL
- **Source control:** GitHub
- **Deployment:** Streamlit Community Cloud

## Repository Structure

```text
PhishGuard-AI/
├── app.py
├── requirements.txt
└── README.md
```

## Deployment on Streamlit Community Cloud

### 1. Push the project to GitHub

Ensure the repository contains:

- `app.py`
- `requirements.txt`
- `README.md`

Do not commit API keys, private credentials or a local database file.

### 2. Create the Streamlit app

1. Open [Streamlit Community Cloud](https://share.streamlit.io/).
2. Sign in with the GitHub account that owns or can access the repository.
3. Select **Create app**.
4. Choose the PhishGuard AI repository.
5. Select branch `main`.
6. Set the main file path to `app.py`.
7. Deploy the application.

### 3. Configure Streamlit Secrets

Open the deployed app's **Manage app → Settings → Secrets** section and configure:

```toml
GROQ_API_KEY = "your_actual_groq_api_key"
GROQ_MODEL = "openai/gpt-oss-20b"
```

Never place the real API key in `app.py`, GitHub commits, screenshots or public documentation.

### 4. Database configuration

By default, the app uses a local SQLite database file named `phishguard_history.db`.

For durable cloud history, configure a managed PostgreSQL database and add its connection URL to Streamlit Secrets:

```toml
DATABASE_URL = "postgresql://username:password@host:5432/database"
```

The application normalizes standard PostgreSQL URLs for the `psycopg` driver.

**Important:** Local files on cloud application instances may not survive restarts, rebuilds or redeployments. SQLite is convenient for an MVP demonstration, but it is not a reliable persistent cloud database unless the hosting platform provides durable storage.

## User Interface and Analysis Workflow

1. Open the application.
2. Select **Paste email content** or **Upload .eml file**.
3. Submit the email using the visible Analyze button.
4. Review extracted sender information and authentication results.
5. Inspect detected indicators and URLs.
6. Review the heuristic risk score and risk classification.
7. Read the AI-generated explanation and security recommendations.
8. Open **Email History** to revisit saved reports.

## Testing Checklist

- [ ] Submit a normal, synthetic legitimate email.
- [ ] Submit a synthetic phishing email with several URLs.
- [ ] Upload a valid `.eml` test file.
- [ ] Confirm the Analyze button is visible and usable after entering content.
- [ ] Confirm the Analyze button is usable after selecting a file.
- [ ] Refresh the app and inspect Email History.
- [ ] Verify the application displays rule-based results when Groq is unavailable.
- [ ] Verify the application handles malformed email files gracefully.

## Security, Privacy and Limitations

This hackathon MVP does not include user authentication. Consequently, the Email History is shared among visitors to the same deployed application.

- Use synthetic email samples for testing and demonstrations.
- Do not submit real confidential emails, personal information or sensitive business messages.
- Do not expose Groq API keys or database credentials.
- The application does not visit extracted URLs or check live domain reputation.
- It does not detonate or scan email attachments for malware.
- SPF, DKIM and DMARC values are read from supplied headers; they are not independently verified.
- URL and language checks are heuristic and can produce false positives or false negatives.
- A low risk score is not proof that an email is legitimate.

A production deployment would require stronger privacy controls, authentication, durable storage, monitoring, rate limiting and security testing.

## Project Objective

To help users identify potential phishing emails, understand associated risks, review previous analysis results and make safer decisions before interacting with suspicious messages.

---

**PhishGuard AI — Intelligent Phishing Email Detection and Analysis System**
