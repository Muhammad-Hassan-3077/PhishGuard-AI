"""Dev-only Gmail auth smoke test.

Usage (local only, test account):
    python tools/auth_smoke_test.py

This script proves OAuth + read-only Gmail fetch works. It prints only the
masked connected address and the message count. It never prints tokens,
secrets, raw email bodies, or full headers.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gmail_inbox import auth, config, reader  # noqa: E402


def main() -> int:
    if not config.CLIENT_ID or not config.CLIENT_SECRET:
        print("Missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET configuration.")
        return 2

    print("Starting local Gmail read-only smoke test...")
    print(f"Redirect URI: {config.REDIRECT_URI}")
    print("A browser window will open for the test account only.")

    # Minimal local flow without Streamlit session state.
    from google_auth_oauthlib.flow import InstalledAppFlow

    flow = InstalledAppFlow.from_client_config(
        {
            "installed": {
                "client_id": config.CLIENT_ID,
                "client_secret": config.CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": [config.REDIRECT_URI, "http://localhost"],
            }
        },
        scopes=[config.SCOPE],
    )
    creds = flow.run_local_server(port=8501, access_type="online", prompt="select_account")
    granted = set(getattr(creds, "scopes", None) or [])
    if granted != {config.SCOPE}:
        print("Refused: granted scopes were not exactly gmail.readonly.")
        return 3
    if getattr(creds, "refresh_token", None):
        print("Refused: unexpected refresh token.")
        return 4

    masked = None
    service = reader.build_service(creds)
    profile = service.users().getProfile(userId="me").execute(num_retries=2)
    address = str(profile.get("emailAddress", "")).strip()
    local, _, domain = address.partition("@")
    masked = (local[:1] + "***@" + domain) if domain else "***"

    messages, skipped = reader.fetch_recent_capped(creds, n=10)
    print(f"Connected account: {masked}")
    print(f"Messages fetched: {len(messages)}")
    print(f"Messages skipped (too large): {len(skipped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())