# PhishGuard AI
## Intelligent Phishing Email Detection and Analysis System

PhishGuard AI is a Streamlit-based cybersecurity web application that helps users inspect suspicious emails. It extracts email details, checks common phishing indicators, calculates a transparent heuristic risk score, and can use a Groq-hosted language model to explain the findings.

## Core features

1. **Email Submission** — paste email content or upload an `.eml` file.
2. **Email Header Analysis** — inspect sender, Reply-To, and available SPF/DKIM/DMARC results.
3. **Suspicious URL Detection** — extract links and flag common URL characteristics.
4. **Phishing Pattern Detection** — identify selected urgency, credential-request, impersonation and social-engineering language patterns.
5. **Risk Scoring** — calculate a heuristic score from 0–100 and assign Low, Medium, High or Critical.
6. **AI-Powered Threat Explanation** — use Groq and the configured LLM to explain evidence.
7. **Security Recommendations** — provide practical safety recommendations.
8. **Analysis Results Dashboard** — display the score, indicators, URLs and explanation.
9. **Email History** — save and review previous analyses using SQLite.

## Technology stack

- Python
- Streamlit
- Groq API
- Groq-hosted LLM (`openai/gpt-oss-20b` by default)
- SQLite
- GitHub
- Streamlit Community Cloud

## Project files

```text
PhishGuard-AI/
├── app.py
├── requirements.txt
└── README.md
```

## Run locally

1. Install Python 3.10 or newer.
2. Clone the repository:
   ```bash
   git clone https://github.com/YOUR-USERNAME/PhishGuard-AI.git
   cd PhishGuard-AI
   ```
3. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   ```
   Windows PowerShell:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
   macOS/Linux:
   ```bash
   source .venv/bin/activate
   ```
4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
5. Configure the Groq API key (optional for rule-based analysis; required for AI explanations).

   Windows PowerShell:
   ```powershell
   $env:GROQ_API_KEY="your_groq_api_key"
   $env:GROQ_MODEL="openai/gpt-oss-20b"
   ```

   macOS/Linux:
   ```bash
   export GROQ_API_KEY="your_groq_api_key"
   export GROQ_MODEL="openai/gpt-oss-20b"
   ```
6. Start the application:
   ```bash
   streamlit run app.py
   ```

Without a Groq API key, the rule-based analysis still works and the app displays a notice that AI explanations are not configured.

## Deploy on Streamlit Community Cloud

1. Push `app.py`, `requirements.txt` and `README.md` to a GitHub repository.
2. Sign in to Streamlit Community Cloud.
3. Create a new app and select the repository, branch and `app.py`.
4. Before or after deployment, open the app's **Settings → Secrets** and add:
   ```toml
   GROQ_API_KEY = "your_groq_api_key"
   GROQ_MODEL = "openai/gpt-oss-20b"
   ```
5. Deploy or reboot the app.

Never commit API keys, passwords, or private credentials to GitHub.

## How the analysis works

- The app parses the supplied email text or `.eml` message.
- It extracts selected headers, authentication results and URLs.
- Rule-based checks look for suspicious URL characteristics and common social-engineering language.
- A transparent heuristic score is calculated from the indicators found.
- If Groq credentials are configured, the model explains the collected evidence and offers recommendations.
- The analysis is saved to the local SQLite history database.

## Important limitations and safe-use notes

- A low score does **not** prove that an email is legitimate.
- The risk score is a prototype heuristic, not a validated probability of phishing.
- SPF/DKIM/DMARC results are only displayed when they are included in the provided email headers. The app does not independently verify authentication.
- URLs are extracted and inspected as text only. The app does not open or visit them.
- This MVP does not scan attachments, query live threat-intelligence feeds, or perform malware detonation.
- Email content is untrusted input. The AI prompt instructs the model to treat it as data rather than instructions, but no prompt-injection defense is perfect.
- Avoid uploading confidential, personal, or sensitive emails unless you have permission and understand the privacy implications of sending relevant email excerpts to an external AI provider.
- The SQLite history database is stored in the app's filesystem. On hosted environments with ephemeral storage, records may not survive app restarts or redeployments. For durable multi-user history, connect a managed database in a later iteration.

## License

Add an appropriate license before public distribution.
