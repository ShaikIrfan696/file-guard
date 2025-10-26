import smtplib, os
from email.message import EmailMessage
from datetime import datetime

def log_event(cfg, message):
    os.makedirs(cfg.get("logs_path","logs"), exist_ok=True)
    path = os.path.join(cfg.get("logs_path","logs"), "behavior.log")
    with open(path, "a") as f:
        f.write(f"[{datetime.now().isoformat()}] {message}\n")

def send_email(cfg, subject, body):
    if not cfg.get("email_notify"):
        return False
    smtp_server = cfg.get("email_smtp_server")
    smtp_port = cfg.get("email_smtp_port")
    email_from = cfg.get("email_from")
    password = cfg.get("email_password")
    email_to = cfg.get("email_to")
    if not smtp_server or not smtp_port or not email_from or not password:
        log_event(cfg, f"Email not sent: SMTP details missing. Intended subject: {subject}")
        return False
    try:
        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = email_from
        msg['To'] = email_to
        msg.set_content(body)
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(email_from, password)
            server.send_message(msg)
        log_event(cfg, f"Email sent: {subject} -> {email_to}")
        return True
    except Exception as e:
        log_event(cfg, f"Email send failed: {e}")
        return False
