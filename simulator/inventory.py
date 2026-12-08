import random
from datetime import datetime, timezone

FIRST_NAMES = ["james", "mary", "john", "patricia", "robert", "jennifer", "michael", "linda", "william", "elizabeth", "david", "barbara", "richard", "susan", "joseph", "jessica", "thomas", "sarah", "charles", "karen"]
LAST_NAMES = ["smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis", "rodriguez", "martinez", "hernandez", "lopez", "gonzalez", "wilson", "anderson", "thomas", "taylor", "moore", "jackson", "martin"]
WORKSTATION_PREFIXES = ["ws", "lt", "desk"]
SERVER_NAMES = ["fileserver", "appserver"]
DC_NAME = "dc01"
# real Meraki gear for a ~1,200-person high school, management VLAN
NETWORK_GEAR = [("mx-edge", "MX250"), ("ms-core-01", "MS425")] + [(f"ms-access-0{i}", "MS120") for i in range(1, 5)] + [(f"mr-ap-0{i}", "MR46") for i in range(1, 7)]
MX_HOSTNAME = "mx-edge"
INTERNAL_DNS_IP = "10.10.10.53"

# servers/DC, staff, students, management
VLAN_PREFIXES = {"server": "10.10.10", "staff": "10.10.20", "student": "10.10.30", "management": "10.10.99"}

DEVICE_COUNTS = [("workstation", 25), ("server", 2), ("domain_controller", 1)]

SIMULATED_PERIOD_START = datetime(2026, 1, 1, tzinfo=timezone.utc)
SIMULATED_PERIOD_END = datetime(2027, 1, 1, tzinfo=timezone.utc)

# live mode passes a period around now; leases from the fixed 2026 period would expire mid-run
def generate_inventory(seed: int, period_start=None, period_end=None) -> tuple[list[dict], list[dict], list[dict]]:
    period_start = period_start or SIMULATED_PERIOD_START
    period_end = period_end or SIMULATED_PERIOD_END
    rng = random.Random(seed)

    identities = []
    for i in range(20):
        first = FIRST_NAMES[i]
        last = rng.choice(LAST_NAMES)
        identities.append({
            "external_id": f"user-{i + 1:03d}",
            "username": f"{first}.{last}",
            "display_name": f"{first.capitalize()} {last.capitalize()}",
        })

    devices = []
    leases = []
    counter = 1
    workstation_index = 0
    next_host = {vlan: 11 for vlan in VLAN_PREFIXES}

    def next_ip(vlan: str) -> str:
        ip = f"{VLAN_PREFIXES[vlan]}.{next_host[vlan]}"
        next_host[vlan] += 1
        return ip

    def add_device(hostname: str, device_type: str, vlan: str, primary_identity_id, model=None):
        nonlocal counter
        mac_address = f"aa:bb:cc:dd:ee:{counter:02x}"
        ip = next_ip(vlan)
        devices.append({
            "external_id": f"device-{counter:03d}",
            "hostname": hostname,
            "device_type": device_type,
            "mac_address": mac_address,
            "primary_identity_id": primary_identity_id,
            "ip": ip,
            "model": model,
        })
        leases.append({
            "mac": mac_address,
            "ip": ip,
            "leased_at": period_start.isoformat(),
            "expires_at": period_end.isoformat(),
        })
        counter += 1

    for device_type, count in DEVICE_COUNTS:
        for i in range(count):
            if device_type == "workstation":
                prefix = rng.choice(WORKSTATION_PREFIXES)
                hostname = f"{prefix}-{counter:03d}"
            elif device_type == "server":
                hostname = f"{SERVER_NAMES[i % len(SERVER_NAMES)]}-{counter:03d}"
            else:
                hostname = DC_NAME

            if device_type == "workstation":
                primary_identity_id = identities[workstation_index % len(identities)]["external_id"]
                vlan = "staff" if workstation_index % 2 == 0 else "student"
                workstation_index += 1
            else:
                primary_identity_id = None
                vlan = "server"

            add_device(hostname, device_type, vlan, primary_identity_id)

    # generated last and rng-free so the AD/Defender streams never shift
    for hostname, model in NETWORK_GEAR:
        add_device(hostname, "network_device", "management", None, model)

    return identities, devices, leases
