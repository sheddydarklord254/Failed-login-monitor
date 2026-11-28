"""Email an alert after repeated failed Windows logons (Security event 4625).

Run from an Administrator terminal:
    python login_monitor.py --test-email
    python login_monitor.py
"""
import json
import logging
import smtplib
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONFIG_FILE = BASE / "config.json"
STATE_FILE = BASE / "state.json"
LOG_FILE = BASE / "monitor.log"

THRESHOLD = 5          # failed attempts...
WINDOW_MINUTES = 10    # ...within this many minutes
POLL_SECONDS = 30

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# Logon types a person (not a background service) would cause
LOGON_TYPES = {
    "2": "keyboard", "3": "network", "7": "unlock screen",
    "8": "network (cleartext)", "10": "remote desktop", "11": "cached credentials",
}


def query_events():
    """Return XML for 4625 events inside the time window."""
    ms = WINDOW_MINUTES * 60 * 1000
    query = f"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    result = subprocess.run(
        ["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml",
         "/e:Events", "/rd:true", "/c:200"],
        capture_output=True, text=True, errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(f"Cannot read Security log (run as Administrator): {result.stderr.strip()}")
    return result.stdout


def parse_events(xml_text):
    events = []
    for event in ET.fromstring(xml_text).findall("e:Event", NS):
        data = {d.get("Name"): (d.text or "") for d in event.findall("e:EventData/e:Data", NS)}
        if data.get("LogonType") not in LOGON_TYPES:
            continue
        events.append({
            "time": event.find("e:System/e:TimeCreated", NS).get("SystemTime"),
            "user": data.get("TargetUserName", "?"),
            "type": LOGON_TYPES[data["LogonType"]],
            "ip": data.get("IpAddress", "-"),
            "process": data.get("ProcessName", "-"),
        })
    return events


def new_events(events, last_alerted):
    """Events not already covered by an earlier alert."""
    return [e for e in events if e["time"] > last_alerted]


def build_alert(events):
    lines = [
        f"{len(events)} failed logons on {socket.gethostname()} "
        f"within {WINDOW_MINUTES} minutes.", "",
        "Time (UTC) | Account | Method | Source IP | Process",
    ]
    for e in events:
        lines.append(f"{e['time'][:19]} | {e['user']} | {e['type']} | {e['ip']} | {e['process']}")
    lines += ["", "If this was not you: disconnect from untrusted networks, "
                  "change your password, and check for successful logons (event 4624)."]
    return "\n".join(lines)


def send_email(config, subject, body):
    msg = EmailMessage()
    msg["From"] = config["sender"]
    msg["To"] = config["recipient"]
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30) as smtp:
        smtp.login(config["sender"], config["app_password"])
        smtp.send_message(msg)


def load_state():
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {"last_alerted": "", "pending": []}


def check_once(config, state):
    events = new_events(parse_events(query_events()), state["last_alerted"])
    if len(events) >= THRESHOLD:
        # Queue first, so an offline laptop does not lose the alert
        state["pending"].append(build_alert(events))
        state["last_alerted"] = max(e["time"] for e in events)
        STATE_FILE.write_text(json.dumps(state))
        logging.warning("Threshold reached: %d failed logons", len(events))
    while state["pending"]:
        send_email(config, "ALERT: repeated failed logons on your laptop", state["pending"][0])
        state["pending"].pop(0)
        STATE_FILE.write_text(json.dumps(state))
        logging.info("Alert emailed")


def main():
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    config = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
    if "--test-email" in sys.argv:
        send_email(config, "Login monitor test", "Email delivery works.")
        print("Test email sent.")
        return
    query_events()  # fail loudly at startup if there is no permission
    state = load_state()
    logging.info("Monitor started")
    while True:
        try:
            check_once(config, state)
        except Exception:
            logging.exception("Check failed; will retry")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()