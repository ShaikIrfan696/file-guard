# FileGuard AI (GUI edition)

This build includes a simple Tkinter GUI with ON / OFF buttons to start/stop monitoring.
- VirusTotal API key has been integrated.
- Email notifications are enabled but you must provide SMTP sender credentials (see config.json).
- Two demo files included: `demo_safe.txt` (harmless) and `demo_malicious.py` (simulates a malicious file by creating a folder).

## How it looks
- On launching `python app.py`, a small window appears with:
  - ON button: start monitoring Downloads (or configured path)
  - OFF button: stop monitoring
  - Report box: shows the last analysis results (file name, VT verdict, risk score, actions)

## Important: Email Sending
To enable automatic emails when an issue is detected, edit `config.json` and fill `email_from` and `email_password`.
For Gmail, create an App Password and use it in `email_password` (recommended).

## Run
```bash
python -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install -r requirements.txt
python app.py
```

## Safety note
The `demo_malicious.py` file is a harmless simulation that will create a folder and write a file for demonstration only.
Do NOT run unknown executables on your primary system without proper sandboxing.
