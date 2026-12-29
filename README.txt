New here? Read START_HERE.txt first.

RUN (Anaconda PowerShell)
  cd <this folder>
  pip install -r requirements.txt
  python app.py
  Open http://localhost:5000   (use localhost, not 127.0.0.1)
TEST
  python test_app.py
REAL GMAIL
  1. console.cloud.google.com: create a project and enable "Gmail API".
  2. Set up the OAuth consent screen (External, Testing) and add your Gmail as a test user.
  3. Credentials > OAuth client ID > Web application.
     Redirect URI: http://localhost:5000/oauth2callback
  4. Create a file named .env next to app.py:
       GOOGLE_CLIENT_ID=your-id
       GOOGLE_CLIENT_SECRET=your-secret
  5. Restart the app. Never share .env or secret.key.

  client id and secret I will uplod this letter(After Deploy)
