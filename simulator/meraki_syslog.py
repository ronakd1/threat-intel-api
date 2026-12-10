import os
import random
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from datetime import datetime, timedelta, timezone
from simulator.inventory import INTERNAL_DNS_IP, MX_HOSTNAME

# (domain, ip) — where a high school's workstations actually go all day
SCHOOL_SITES = [
    ("classroom.google.com", "142.250.72.14"),
    ("docs.google.com", "142.250.72.46"),
    ("canvas.instructure.com", "52.38.118.82"),
    ("www.office.com", "13.107.6.156"),
    ("www.youtube.com", "142.250.72.206"),
    ("www.khanacademy.org", "151.101.1.69"),
    ("quizlet.com", "104.16.132.229"),
]
URL_PATHS = ["/", "/u/0/h", "/courses/1182/assignments", "/watch?v=dQw4w9WgXcQ", "/document/d/1x9Q/edit", "/math/algebra"]
NTP_SERVER_IP = "216.239.35.0"
# content-filter blocks: game/streaming sites students try during class
BLOCKED_SITE_IPS = ["104.18.20.15", "35.186.224.25", "151.101.65.140"]

LATERAL_PORTS = [445, 139, 3389, 22]
DENIED_BURST_PORT = 6881
BEACON_URL = "https://update-check.duckdns.org/gate.php"
FALLBACK_BAD_IP = "203.0.113.66"

# "<epoch>.<9-digit fraction>" like the MX emits
def _syslog_ts(time) -> str:
    return f"{int(time.timestamp())}.{time.microsecond:06d}000"

def _line(time, kind: str, body: str) -> str:
    return f"<134>1 {_syslog_ts(time)} {MX_HOSTNAME} {kind} {body}"

def line_time(line: str):
    return datetime.fromtimestamp(float(line.split(" ")[1]), timezone.utc)

def _mac(device: dict) -> str:
    return device["mac_address"].upper()

def _ephemeral_port(rng: random.Random) -> int:
    return rng.randint(49152, 65535)

def build_firewall_line(rng: random.Random, time, device: dict, dst_ip: str, protocol: str, dport: int, allowed: bool) -> str:
    pattern = "allow all" if allowed else "deny all"
    return _line(time, "firewall", f"src={device['ip']} dst={dst_ip} mac={_mac(device)} protocol={protocol} sport={_ephemeral_port(rng)} dport={dport} pattern: {pattern}")

def build_url_line(rng: random.Random, time, device: dict, dst_ip: str, url: str) -> str:
    dport = 443 if url.startswith("https") else 80
    return _line(time, "urls", f"src={device['ip']}:{_ephemeral_port(rng)} dst={dst_ip}:{dport} mac={_mac(device)} request: GET {url}")

def _workstations(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] == "workstation"]

# each injector gets its own workstation so per-host windows in replays never overlap
def _injector_device(devices: list[dict], seed: int, slot: int) -> dict:
    workstations = _workstations(devices)
    return workstations[(seed + slot * 7) % len(workstations)]

def _benign_line(rng: random.Random, time, device: dict) -> str:
    roll = rng.random()
    if roll < 0.30:
        return build_firewall_line(rng, time, device, INTERNAL_DNS_IP, "udp", 53, True)
    if roll < 0.65:
        _, ip = rng.choice(SCHOOL_SITES)
        return build_firewall_line(rng, time, device, ip, "tcp", 443, True)
    if roll < 0.93:
        domain, ip = rng.choice(SCHOOL_SITES)
        scheme = "https" if rng.random() < 0.9 else "http"
        return build_url_line(rng, time, device, ip, f"{scheme}://{domain}{rng.choice(URL_PATHS)}")
    if roll < 0.98:
        return build_firewall_line(rng, time, device, NTP_SERVER_IP, "udp", 123, True)
    return build_firewall_line(rng, time, device, rng.choice(BLOCKED_SITE_IPS), "tcp", 443, False)

def generate_benign_meraki_syslog(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[str]:
    rng = random.Random(seed)
    eligible = [d for d in devices if d["device_type"] in ("workstation", "server")]

    lines = []
    current_time = start_time
    for _ in range(count):
        current_time += timedelta(seconds=rng.randint(5, 120)) if rng.random() < 0.9 else timedelta(minutes=rng.randint(10, 90))
        lines.append(_benign_line(rng, current_time, rng.choice(eligible)))

    return lines

def _insert(lines: list[str], at_index: int, injected: list[str]) -> list[str]:
    return lines[:at_index + 1] + injected + lines[at_index + 1:]

def inject_lateral_scan_scenario(lines: list[str], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[str]:
    rng = random.Random(seed)
    device = _injector_device(devices, seed, 0)
    targets = [d for d in devices if d["device_type"] in ("workstation", "server", "domain_controller") and d is not device]
    time = line_time(lines[at_index]) + timedelta(seconds=1)
    injected = []
    for i in range(12):
        injected.append(build_firewall_line(rng, time + timedelta(seconds=10 * i), device, targets[i % len(targets)]["ip"], "tcp", LATERAL_PORTS[i % len(LATERAL_PORTS)], True))
    return _insert(lines, at_index, injected)

def inject_denied_burst_scenario(lines: list[str], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[str]:
    rng = random.Random(seed)
    device = _injector_device(devices, seed, 1)
    time = line_time(lines[at_index]) + timedelta(seconds=1)
    injected = [build_firewall_line(rng, time + timedelta(seconds=30 * i), device, f"185.107.56.{10 + i}", "tcp", DENIED_BURST_PORT, False) for i in range(10)]
    return _insert(lines, at_index, injected)

def inject_beaconing_scenario(lines: list[str], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[str]:
    rng = random.Random(seed)
    device = _injector_device(devices, seed, 2)
    time = line_time(lines[at_index]) + timedelta(seconds=1)
    injected = [build_url_line(rng, time + timedelta(seconds=90 * i), device, "45.137.21.9", BEACON_URL) for i in range(8)]
    return _insert(lines, at_index, injected)

def inject_known_bad_ip_scenario(lines: list[str], seed: int, identities: list[dict], devices: list[dict], at_index: int, bad_ip: str) -> list[str]:
    rng = random.Random(seed)
    device = _injector_device(devices, seed, 3)
    time = line_time(lines[at_index]) + timedelta(seconds=1)
    return _insert(lines, at_index, [build_firewall_line(rng, time, device, bad_ip, "tcp", 443, True)])

# read-only peek at the main DB's threat-feed IPs so MERAKI-022 fires in the live demo; the simulator still
# runs standalone - any failure or an empty feed falls back to a fixed documentation address
def load_known_bad_ip(seed: int, database_url: str | None = None) -> str:
    url = database_url or os.getenv("DATABASE_URL", "postgresql+psycopg://tip:local_dev_password@localhost:5432/tip")
    try:
        engine = create_engine(url, connect_args={"connect_timeout": 2})
        with engine.connect() as connection:
            rows = connection.execute(text("SELECT canonical_value FROM indicators WHERE type IN ('ipv4', 'ipv6') ORDER BY id LIMIT 50")).scalars().all()
        engine.dispose()
    except SQLAlchemyError:
        return FALLBACK_BAD_IP
    return random.Random(seed).choice(rows) if rows else FALLBACK_BAD_IP

# ---- scenarios for the MERAKI-027..030 rules ----

def _rng(kind: str, host: dict) -> random.Random:
    return random.Random(f"{kind}:{host['hostname']}")

def scenario_tor_site(start, host: dict) -> list[str]:
    return [build_url_line(_rng("tor", host), start, host, "116.202.120.181", "https://www.torproject.org/download/")]

def scenario_mining_pool(start, host: dict) -> list[str]:
    return [build_firewall_line(_rng("pool", host), start, host, "45.9.148.117", "tcp", 3333, True)]

def scenario_outbound_ssh(start, host: dict) -> list[str]:
    return [build_firewall_line(_rng("ssh", host), start, host, "51.158.64.12", "tcp", 22, True)]

def scenario_file_sharing(start, host: dict) -> list[str]:
    return [build_url_line(_rng("share", host), start, host, "31.216.145.5", "https://mega.nz/file/upload")]
