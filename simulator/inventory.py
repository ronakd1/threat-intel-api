import random
from datetime import datetime, timezone

FIRST_NAMES = ["james", "mary", "john", "patricia", "robert", "jennifer", "michael", "linda", "william", "elizabeth", "david", "barbara", "richard", "susan", "joseph", "jessica", "thomas", "sarah", "charles", "karen"]
LAST_NAMES = ["smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis", "rodriguez", "martinez", "hernandez", "lopez", "gonzalez", "wilson", "anderson", "thomas", "taylor", "moore", "jackson", "martin"]
WORKSTATION_PREFIXES = ["ws", "lt", "desk"]
SERVER_NAMES = ["fileserver", "appserver"]
DC_NAME = "dc01"
NETWORK_DEVICE_NAMES = ["switch-core", "firewall-edge"]

DEVICE_COUNTS = [("workstation", 25), ("server", 2), ("domain_controller", 1), ("network_device", 2)]

SIMULATED_PERIOD_START = datetime(2026, 1, 1, tzinfo=timezone.utc)
SIMULATED_PERIOD_END = datetime(2027, 1, 1, tzinfo=timezone.utc)

def generate_inventory(seed: int) -> tuple[list[dict], list[dict], list[dict]]:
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
    for device_type, count in DEVICE_COUNTS:
        for i in range(count):
            if device_type == "workstation":
                prefix = rng.choice(WORKSTATION_PREFIXES)
                hostname = f"{prefix}-{counter:03d}"
            elif device_type == "server":
                hostname = f"{SERVER_NAMES[i % len(SERVER_NAMES)]}-{counter:03d}"
            elif device_type == "domain_controller":
                hostname = DC_NAME
            else:
                hostname = NETWORK_DEVICE_NAMES[i % len(NETWORK_DEVICE_NAMES)]

            mac_address = f"aa:bb:cc:dd:ee:{counter:02x}"
            ip = f"10.20.1.{counter}"

            if device_type == "workstation":
                primary_identity_id = identities[workstation_index % len(identities)]["external_id"]
                workstation_index += 1
            else:
                primary_identity_id = None

            devices.append({
                "external_id": f"device-{counter:03d}",
                "hostname": hostname,
                "device_type": device_type,
                "mac_address": mac_address,
                "primary_identity_id": primary_identity_id,
                "ip": ip,
            })
            leases.append({
                "mac": mac_address,
                "ip": ip,
                "leased_at": SIMULATED_PERIOD_START.isoformat(),
                "expires_at": SIMULATED_PERIOD_END.isoformat(),
            })
            counter += 1

    return identities, devices, leases
