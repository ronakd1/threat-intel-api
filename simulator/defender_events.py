import copy
import hashlib
import random
from datetime import datetime, timedelta

BENIGN_FILENAMES = [
    "chrome.exe", "msedge.exe", "outlook.exe", "teams.exe", "onedrive.exe", "explorer.exe",
    "svchost.exe", "notepad.exe", "excel.exe", "winword.exe", "powerpnt.exe", "powershell.exe", "cmd.exe",
]

BENIGN_FOLDER_PATHS = {
    "chrome.exe": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "msedge.exe": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "outlook.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\outlook.exe",
    "teams.exe": "C:\\Users\\{user_id}\\AppData\\Local\\Programs\\Teams\\teams.exe",
    "onedrive.exe": "C:\\Users\\{user_id}\\AppData\\Local\\Programs\\OneDrive\\onedrive.exe",
    "explorer.exe": "C:\\Windows\\explorer.exe",
    "svchost.exe": "C:\\Windows\\System32\\svchost.exe",
    "notepad.exe": "C:\\Windows\\System32\\notepad.exe",
    "excel.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\excel.exe",
    "winword.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe",
    "powerpnt.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\powerpnt.exe",
    "powershell.exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "cmd.exe": "C:\\Windows\\System32\\cmd.exe",
}

BENIGN_COMMAND_LINES = {
    "chrome.exe": "chrome.exe",
    "msedge.exe": "msedge.exe",
    "outlook.exe": "outlook.exe /recycle",
    "teams.exe": "teams.exe --processStart Teams.exe",
    "onedrive.exe": "onedrive.exe /background",
    "explorer.exe": "explorer.exe",
    "svchost.exe": "svchost.exe -k netsvcs",
    "notepad.exe": "notepad.exe",
    "excel.exe": "excel.exe",
    "winword.exe": "winword.exe",
    "powerpnt.exe": "powerpnt.exe",
    "powershell.exe": "powershell.exe -Command Get-Process",
    "cmd.exe": "cmd.exe /c dir",
}

NON_OFFICE_INITIATORS = ["explorer.exe", "svchost.exe"]

def _sha256_for(file_name: str) -> str:
    return hashlib.sha256(file_name.encode()).hexdigest()

def _device_id_for(device: dict) -> str:
    return f"device-sha-{device['external_id']}"

def _build_defender_event(report_id: int, time, identity: dict, device: dict, file_name: str, initiating: str) -> dict:
    # use identity["external_id"] (fixed "user-NNN" format), never identity["username"] (free-text
    # name from inventory.py's FIRST_NAMES/LAST_NAMES), so FolderPath can never pick up a substring
    # like "temp" from a future name (e.g. "Temple"/"Kemp") and falsely satisfy DEFEND-008.
    command_line = BENIGN_COMMAND_LINES[file_name]
    folder_path = BENIGN_FOLDER_PATHS[file_name].replace("{user_id}", identity["external_id"])
    initiating_folder = BENIGN_FOLDER_PATHS[initiating].replace("{user_id}", identity["external_id"])
    initiating_command = BENIGN_COMMAND_LINES[initiating]

    return {
        "Timestamp": time.isoformat(),
        "DeviceId": _device_id_for(device),
        "DeviceName": f"{device['hostname']}.corp.local",
        "ActionType": "ProcessCreated",
        "FileName": file_name,
        "FolderPath": folder_path,
        "SHA256": _sha256_for(file_name),
        "ProcessId": 1000 + report_id % 9000,
        "ProcessCommandLine": command_line,
        "AccountDomain": "CORP",
        "AccountName": identity["username"],
        "InitiatingProcessFileName": initiating,
        "InitiatingProcessFolderPath": initiating_folder,
        "InitiatingProcessCommandLine": initiating_command,
        "InitiatingProcessId": 2000 + report_id % 9000,
        "InitiatingProcessAccountName": identity["username"],
        "ReportId": report_id,
    }

def generate_benign_defender_events(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(seed)
    eligible_devices = [d for d in devices if d["device_type"] in ("workstation", "server")]

    events = []
    current_time = start_time
    report_id = 1
    for _ in range(count):
        gap = timedelta(minutes=rng.randint(1, 15)) if rng.random() < 0.85 else timedelta(hours=rng.randint(1, 6))
        current_time += gap

        identity = rng.choice(identities)
        device = rng.choice(eligible_devices)
        file_name = rng.choice(BENIGN_FILENAMES)

        if file_name in ("cmd.exe", "powershell.exe"):
            initiating = rng.choice(NON_OFFICE_INITIATORS)
        else:
            initiating = "explorer.exe"

        events.append(_build_defender_event(report_id, current_time, identity, device, file_name, initiating))
        report_id += 1

    return events

def _eligible_device(devices: list[dict], rng: random.Random) -> dict:
    return rng.choice([d for d in devices if d["device_type"] in ("workstation", "server")])

def inject_lolbin_then_persistence_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    identity = rng.choice(identities)
    device = _eligible_device(devices, rng)

    current_time = datetime.fromisoformat(events[at_index]["Timestamp"]) + timedelta(seconds=5)

    encoded_event = copy.deepcopy(events[at_index])
    encoded_event["Timestamp"] = current_time.isoformat()
    encoded_event["DeviceId"] = _device_id_for(device)
    encoded_event["DeviceName"] = f"{device['hostname']}.corp.local"
    encoded_event["AccountDomain"] = "CORP"
    encoded_event["AccountName"] = identity["username"]
    encoded_event["InitiatingProcessAccountName"] = identity["username"]
    encoded_event["FileName"] = "powershell.exe"
    encoded_event["FolderPath"] = BENIGN_FOLDER_PATHS["powershell.exe"]
    encoded_event["ProcessCommandLine"] = "powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdA=="
    encoded_event["InitiatingProcessFileName"] = "explorer.exe"
    encoded_event["InitiatingProcessFolderPath"] = BENIGN_FOLDER_PATHS["explorer.exe"]
    encoded_event["InitiatingProcessCommandLine"] = BENIGN_COMMAND_LINES["explorer.exe"]
    encoded_event["ReportId"] = events[at_index]["ReportId"] + 100000

    current_time += timedelta(seconds=rng.randint(2, 10))
    persistence_event = copy.deepcopy(encoded_event)
    persistence_event["Timestamp"] = current_time.isoformat()
    persistence_event["FileName"] = "schtasks.exe"
    persistence_event["FolderPath"] = "C:\\Windows\\System32\\schtasks.exe"
    persistence_event["ProcessCommandLine"] = "schtasks.exe /create /tn Updater /tr powershell.exe /sc onlogon"
    persistence_event["InitiatingProcessFileName"] = "powershell.exe"
    persistence_event["InitiatingProcessFolderPath"] = BENIGN_FOLDER_PATHS["powershell.exe"]
    persistence_event["InitiatingProcessCommandLine"] = encoded_event["ProcessCommandLine"]
    persistence_event["ReportId"] = encoded_event["ReportId"] + 1

    injected = [encoded_event, persistence_event]
    return events[:at_index + 1] + injected + events[at_index + 1:]

def inject_shadow_copy_then_admin_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    identity = rng.choice(identities)
    device = _eligible_device(devices, rng)

    current_time = datetime.fromisoformat(events[at_index]["Timestamp"]) + timedelta(seconds=5)

    shadow_event = copy.deepcopy(events[at_index])
    shadow_event["Timestamp"] = current_time.isoformat()
    shadow_event["DeviceId"] = _device_id_for(device)
    shadow_event["DeviceName"] = f"{device['hostname']}.corp.local"
    shadow_event["AccountDomain"] = "CORP"
    shadow_event["AccountName"] = identity["username"]
    shadow_event["InitiatingProcessAccountName"] = identity["username"]
    shadow_event["FileName"] = "vssadmin.exe"
    shadow_event["FolderPath"] = "C:\\Windows\\System32\\vssadmin.exe"
    shadow_event["ProcessCommandLine"] = "vssadmin.exe delete shadows /all /quiet"
    shadow_event["InitiatingProcessFileName"] = "cmd.exe"
    shadow_event["InitiatingProcessFolderPath"] = BENIGN_FOLDER_PATHS["cmd.exe"]
    shadow_event["InitiatingProcessCommandLine"] = BENIGN_COMMAND_LINES["cmd.exe"]
    shadow_event["ReportId"] = events[at_index]["ReportId"] + 200000

    current_time += timedelta(seconds=rng.randint(2, 10))
    admin_event = copy.deepcopy(shadow_event)
    admin_event["Timestamp"] = current_time.isoformat()
    admin_event["FileName"] = "net.exe"
    admin_event["FolderPath"] = "C:\\Windows\\System32\\net.exe"
    admin_event["ProcessCommandLine"] = "net.exe localgroup administrators backdoor /add"
    admin_event["InitiatingProcessFileName"] = "cmd.exe"
    admin_event["InitiatingProcessFolderPath"] = BENIGN_FOLDER_PATHS["cmd.exe"]
    admin_event["InitiatingProcessCommandLine"] = BENIGN_COMMAND_LINES["cmd.exe"]
    admin_event["ReportId"] = shadow_event["ReportId"] + 1

    injected = [shadow_event, admin_event]
    return events[:at_index + 1] + injected + events[at_index + 1:]
