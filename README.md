
# PhishGuard AI

## Intelligent Phishing Email Detection and Analysis System

PhishGuard AI is a Python-based cybersecurity web application built with Streamlit and Groq AI. It helps users inspect suspicious emails, identify common phishing indicators, calculate risk scores and understand potential email threats.

## Core Features

1. **Email Submission:** Paste email content or upload an `.eml` file.
2. **Email Header Analysis:** Extract sender, Reply-To and available authentication information.
3. **Suspicious URL Detection:** Extract URLs and identify suspicious URL characteristics.
4. **Phishing Pattern Detection:** Identify urgent language, account threats, credential requests and social engineering indicators.
5. **Risk Scoring System:** Calculate a score from 0–100 and classify risk as Low, Medium, High or Critical.
6. **AI-Powered Threat Explanation:** Use Groq API to explain detected threats.
7. **Security Recommendations:** Display practical security recommendations.
8. **Analysis Results Dashboard:** Display risk scores, indicators, URLs and explanations.
9. **Email History:** Save and retrieve previous analyses for each signed-in user.

## Technology Stack

- Python
- Streamlit
- Groq API
- OpenAI GPT-OSS 20B model through Groq
- SQLAlchemy
- SQLite / PostgreSQL
- GitHub

## Project Structure

```text
PhishGuard-AI/
│
├── app.py
├── requirements.txt
├── README.md
└── .streamlit/
    └── secrets.toml
```

## Installation

Install the project dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

Configure the following values in Streamlit Cloud under:

**App Settings → Secrets**

```toml
GROQ_API_KEY = "your_groq_api_key"
GROQ_MODEL = "openai/gpt-oss-20b"

DATABASE_URL = "sqlite:///phishguard_history.db"

[APP_USERS]
hassan = "YOUR_GENERATED_PASSWORD_HASH"
```

Replace the API key and password hash with your actual values.

### Generate a Password Hash

Run this command in a Python terminal:

```bash
python -c "import secrets,hashlib,getpass; p=getpass.getpass('Password: '); s=secrets.token_bytes(16); print('pbkdf2_sha256$600000$'+s.hex()+'$'+hashlib.pbkdf2_hmac('sha256',p.encode(),s,600000).hex())"
```

Copy the generated hash into the `APP_USERS` section of Streamlit Secrets.

You can add additional users by adding more usernames and their password hashes under `[APP_USERS]`.

## Run Locally

Start the application:

```bash
streamlit run app.py
```

## Deployment

1. Push `app.py`, `requirements.txt` and `README.md` to GitHub.
2. Open Streamlit Community Cloud.
3. Connect your GitHub repository.
4. Select `app.py` as the main application file.
5. Configure the required secrets.
6. Deploy the application.

## Database Configuration

SQLite is suitable for local development and testing.

For persistent cloud email history, configure a managed PostgreSQL database and provide its connection URL through `DATABASE_URL`.

SQLite files on cloud hosting may not survive application restarts or redeployments.

## Testing Checklist

- Test a legitimate email.
- Test a phishing email containing multiple suspicious URLs.
- Test uploading an `.eml` file.
- Check whether email history remains available after refreshing.
- Verify the application continues to provide rule-based results if Groq is unavailable.
- Verify that separate user accounts cannot access each other's history.

## Security and Limitations

- Never publish API keys or passwords in GitHub.
- Keep Streamlit Secrets private.
- Use synthetic email samples for demonstrations.
- The application does not visit URLs or perform live domain reputation checks.
- It does not scan email attachments for malware.
- SPF, DKIM and DMARC results are extracted from supplied headers; they are not independently verified.
- A low risk score does not guarantee that an email is legitimate.
- Authentication is a basic MVP implementation and should receive a security review before production use.

## Project Objective

To help users identify potential phishing emails, understand associated risks, review previous analysis results and make safer decisions before interacting with suspicious messages.
