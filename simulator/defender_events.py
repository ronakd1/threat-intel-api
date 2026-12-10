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

# ---- DeviceRegistryEvents / DeviceFileEvents / DeviceNetworkEvents (MDE advanced hunting schema) ----

def _initiating(identity: dict, initiating: str) -> dict:
    folder = BENIGN_FOLDER_PATHS.get(initiating, f"C:\\Windows\\System32\\{initiating}").replace("{user_id}", identity["external_id"])
    return {
        "InitiatingProcessAccountDomain": "corp", "InitiatingProcessAccountName": identity["username"],
        "InitiatingProcessFileName": initiating, "InitiatingProcessFolderPath": folder,
        "InitiatingProcessCommandLine": BENIGN_COMMAND_LINES.get(initiating, initiating), "InitiatingProcessId": 3000 + len(initiating) * 7,
    }

def _device_columns(report_id: int, time, device: dict, action_type: str) -> dict:
    return {"Timestamp": time.isoformat(), "DeviceId": _device_id_for(device), "DeviceName": f"{device['hostname']}.corp.local", "ActionType": action_type}

def build_registry_event(report_id: int, time, identity: dict, device: dict, key: str, value_name: str, value_data: str, initiating: str, value_type: str = "String") -> dict:
    return {**_device_columns(report_id, time, device, "RegistryValueSet"), "RegistryKey": key, "RegistryValueType": value_type,
            "RegistryValueName": value_name, "RegistryValueData": value_data, "PreviousRegistryValueData": "",
            **_initiating(identity, initiating), "ReportId": report_id}

def build_file_event(report_id: int, time, identity: dict, device: dict, action: str, file_name: str, folder_path: str, initiating: str, previous_file_name: str | None = None) -> dict:
    event = {**_device_columns(report_id, time, device, action), "FileName": file_name, "FolderPath": folder_path, "SHA256": _sha256_for(file_name),
             "FileSize": 2048 + len(file_name) * 97, **_initiating(identity, initiating), "ReportId": report_id}
    if previous_file_name:
        event["PreviousFileName"] = previous_file_name
        event["PreviousFolderPath"] = folder_path.rsplit("\\", 1)[0] + "\\" + previous_file_name
    return event

def build_network_event(report_id: int, time, identity: dict, device: dict, remote_ip: str, remote_port: int, remote_url: str, initiating: str) -> dict:
    private = remote_ip.startswith(("10.", "192.168.", "172.16."))
    return {**_device_columns(report_id, time, device, "ConnectionSuccess"), "RemoteIP": remote_ip, "RemotePort": remote_port, "RemoteUrl": remote_url,
            "LocalIP": device.get("ip", "10.10.20.11"), "LocalPort": 49152 + report_id % 16000, "Protocol": "Tcp", "LocalIPType": "Private",
            "RemoteIPType": "Private" if private else "Public", **_initiating(identity, initiating), "ReportId": report_id}

def build_process_event(report_id: int, time, identity: dict, device: dict, file_name: str, folder_path: str, command_line: str, initiating: str = "cmd.exe") -> dict:
    event = _build_defender_event(report_id, time, identity, device, "cmd.exe", initiating)
    event.update({"FileName": file_name, "FolderPath": folder_path, "ProcessCommandLine": command_line, "SHA256": _sha256_for(file_name)})
    return event

BENIGN_REGISTRY = [
    ("HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Word\\Reading Locations\\Document 0", "Datetime", "2026-01-01T08:12", "winword.exe"),
    ("HKEY_LOCAL_MACHINE\\SOFTWARE\\Google\\Update\\ClientState\\{8A69D345-D564-463C-AFF1-A69D9E530F96}", "LastCheckSuccess", "1", "chrome.exe"),
    ("HKEY_CURRENT_USER\\Software\\Microsoft\\Teams", "LoggedInOnce", "1", "teams.exe"),
    ("HKEY_CURRENT_USER\\Software\\Microsoft\\OneDrive", "LastSignInTime", "1767254400", "onedrive.exe"),
    # OneDrive and Teams rewrite their own Run entries on every new profile and update - constant on shared lab PCs
    ("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "OneDrive", "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background", "onedrive.exe"),
    ("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "com.squirrel.Teams.Teams", "C:\\Users\\Public\\Teams\\Update.exe --processStart Teams.exe", "teams.exe"),
]
BENIGN_FILES = [
    ("FileCreated", "worksheet.pdf", "C:\\Users\\{user_id}\\Downloads\\worksheet.pdf", "chrome.exe", None),
    ("FileCreated", "essay.docx", "C:\\Users\\{user_id}\\Documents\\essay.docx", "winword.exe", None),
    ("FileCreated", "grades.xlsx", "C:\\Users\\{user_id}\\Documents\\grades.xlsx", "excel.exe", None),
    ("FileRenamed", "essay.docx", "C:\\Users\\{user_id}\\Documents\\essay.docx", "winword.exe", "~WRL0001.tmp"),
]
BENIGN_CONNECTIONS = [
    ("142.250.80.46", 443, "www.google.com", "chrome.exe"),
    ("52.113.194.132", 443, "teams.microsoft.com", "teams.exe"),
    ("13.107.42.12", 443, "onedrive.live.com", "onedrive.exe"),
    ("10.10.10.53", 53, "", "svchost.exe"),
]

def benign_extra_event(rng: random.Random, report_id: int, time, identities: list[dict], devices: list[dict]) -> dict:
    identity = rng.choice(identities)
    device = rng.choice([d for d in devices if d["device_type"] in ("workstation", "server")])
    roll = rng.random()
    if roll < 0.35:
        key, name, data, initiating = rng.choice(BENIGN_REGISTRY)
        return build_registry_event(report_id, time, identity, device, key, name, data, initiating)
    if roll < 0.70:
        action, file_name, folder, initiating, previous = rng.choice(BENIGN_FILES)
        return build_file_event(report_id, time, identity, device, action, file_name, folder.replace("{user_id}", identity["external_id"]), initiating, previous)
    remote_ip, port, url, initiating = rng.choice(BENIGN_CONNECTIONS)
    return build_network_event(report_id, time, identity, device, remote_ip, port, url, initiating)

def generate_benign_defender_extras(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(f"{seed}:extras")
    events = []
    current_time = start_time
    for n in range(count):
        current_time += timedelta(minutes=rng.randint(1, 15))
        events.append(benign_extra_event(rng, 5_000_000 + n, current_time, identities, devices))
    return events

# ---- attack scenarios: plain event lists, shared by test_soc_e2e replays and simulator/live ----

RUN_KEY = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
DEFENDER_POLICY_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection"

def scenario_run_key(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_registry_event(report_id, start, identity, host, RUN_KEY, "OneDriveUpdater", "C:\\Users\\Public\\odu.exe", "reg.exe")]

def scenario_defender_disabled(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_registry_event(report_id, start, identity, host, DEFENDER_POLICY_KEY, "DisableRealtimeMonitoring", "1", "reg.exe", value_type="Dword")]

def scenario_startup_drop(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    folder = f"C:\\Users\\{identity['external_id']}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\sync.lnk"
    return [build_file_event(report_id, start, identity, host, "FileCreated", "sync.lnk", folder, "wscript.exe")]

def scenario_ransomware(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    docs = f"C:\\Users\\{identity['external_id']}\\Documents"
    renames = [build_file_event(report_id + i, start + timedelta(seconds=5 * i), identity, host, "FileRenamed", f"file{i:02d}.docx.locked",
                                f"{docs}\\file{i:02d}.docx.locked", "svch0st.exe", previous_file_name=f"file{i:02d}.docx") for i in range(25)]
    note = build_file_event(report_id + 25, start + timedelta(minutes=3), identity, host, "FileCreated", "README_DECRYPT.txt", f"{docs}\\README_DECRYPT.txt", "svch0st.exe")
    return renames + [note]

def scenario_lsass_comsvcs(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_process_event(report_id, start, identity, host, "rundll32.exe", "C:\\Windows\\System32\\rundll32.exe",
                                "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Users\\Public\\l.dmp full")]

def scenario_procdump_lsass(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_process_event(report_id, start, identity, host, "procdump64.exe", "C:\\Users\\Public\\procdump64.exe", "procdump64.exe -accepteula -ma lsass.exe C:\\Users\\Public\\ls.dmp")]

def scenario_log_wipe(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_process_event(report_id, start, identity, host, "wevtutil.exe", "C:\\Windows\\System32\\wevtutil.exe", "wevtutil.exe cl Security"),
            build_process_event(report_id + 1, start + timedelta(seconds=20), identity, host, "bcdedit.exe", "C:\\Windows\\System32\\bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled no")]

def scenario_powershell_public(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_network_event(report_id, start, identity, host, "198.51.100.23", 443, "raw.example.net", "powershell.exe")]

def scenario_bad_port(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    return [build_network_event(report_id, start, identity, host, "198.51.100.66", 4444, "", "rundll32.exe")]

def scenario_encoded_ps_run_key(start, identity: dict, host: dict, report_id: int) -> list[dict]:
    encoded = build_process_event(report_id, start, identity, host, "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                  "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", initiating="explorer.exe")
    return [encoded, build_registry_event(report_id + 1, start + timedelta(minutes=1), identity, host, RUN_KEY, "WinSvcHelper", "powershell.exe -w hidden -f C:\\Users\\Public\\h.ps1", "powershell.exe")]
