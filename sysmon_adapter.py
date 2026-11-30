import json
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
import requests
from config import CLIENT_API_KEY

API_URL = "http://localhost:8000/events"
CURSOR_FILE = ".sysmon_cursor"

def read_cursor():
    try:
        with open(CURSOR_FILE) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None

def write_cursor(cursor: str):
    with open(CURSOR_FILE, "w") as f:
        f.write(cursor)

def fetch_journal_entries(cursor: str):
    command = ["journalctl", "-u", "sysmon", "-o", "json", "--no-pager", "--after-cursor", cursor]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    return [json.loads(line) for line in lines]

def get_latest_cursor():
    command = ["journalctl", "-u", "sysmon", "-o", "json", "--no-pager", "-n", "1"]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    return json.loads(lines[-1])["__CURSOR"]

def normalize_sysmon_timestamp(system_time: str):
    date_part, _, fraction_and_zone = system_time.partition(".")
    fraction = fraction_and_zone.rstrip("Z")[:6]
    return datetime.fromisoformat(f"{date_part}.{fraction}+00:00")

def parse_network_connection_event(message: str):
    root = ET.fromstring(message)
    event_id = root.findtext("./System/EventID")
    if event_id != "3":
        return None

    hostname = root.findtext("./System/Computer")
    system_time = root.find("./System/TimeCreated").attrib["SystemTime"]

    data = {el.attrib["Name"]: el.text for el in root.findall("./EventData/Data")}

    return {
        "hostname": hostname,
        "occurred_at": normalize_sysmon_timestamp(system_time).isoformat(),
        "destination_ip": data.get("DestinationIp"),
        "destination_port": int(data["DestinationPort"]) if data.get("DestinationPort") else None,
        "process_name": data.get("Image"),
    }

def submit_event(external_event_id: str, fields: dict):
    body = {
        "source": "sysmon",
        "external_event_id": external_event_id,
        "event_type": "network_connection",
        **fields,
    }
    response = requests.post(API_URL, json=body, headers={"X-API-Key": CLIENT_API_KEY}, timeout=10)
    return response

def process_entries(entries: list[dict]):
    to_submit = []
    skipped = 0

    for entry in entries:
        message = entry.get("MESSAGE")
        if not isinstance(message, str):
            skipped += 1
            continue

        try:
            fields = parse_network_connection_event(message)
        except (ET.ParseError, AttributeError, KeyError):
            skipped += 1
            continue

        if fields is None:
            continue

        to_submit.append((entry["__CURSOR"], fields))

    return to_submit, skipped

def run():
    cursor = read_cursor()
    if cursor is None:
        baseline = get_latest_cursor()
        if baseline:
            write_cursor(baseline)
        return {"fetched": 0, "submitted": 0, "skipped": 0}

    entries = fetch_journal_entries(cursor)
    to_submit, skipped = process_entries(entries)

    for external_event_id, fields in to_submit:
        submit_event(external_event_id, fields)

    last_cursor = entries[-1]["__CURSOR"] if entries else cursor
    write_cursor(last_cursor)

    return {"fetched": len(entries), "submitted": len(to_submit), "skipped": skipped}

if __name__ == "__main__":
    print(run())
