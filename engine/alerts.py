import os, json
import urllib.request

WEBHOOK = os.getenv("ALERT_WEBHOOK_URL")  # Discord ya Slack, optional

def _post(text):
    if not WEBHOOK:
        return
    # Discord "content" maangta hai, Slack "text"; dono bhej do
    body = json.dumps({"content": text, "text": text}).encode()
    req = urllib.request.Request(WEBHOOK, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print(f"[alert] webhook failed: {e}")

def alert_new(findings):
    for f in findings:
        line = f'[{f["severity"]}] {f["cloud"]}:{f["resource"]} {f["issue"]} {f["detail"]}'
        print("ALERT NEW      ", line)
        _post(f"NEW finding: {line}")

def alert_resolved(rows):
    for r in rows:
        line = f'{r["cloud"]}:{r["resource"]} {r["issue"]} {r["detail"]}'
        print("ALERT RESOLVED ", line)
        _post(f"RESOLVED: {line}")

def alert_text(text):
    print("ALERT", text)
    _post(text)