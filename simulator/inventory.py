import random

FIRST_NAMES = ["james", "mary", "john", "patricia", "robert", "jennifer", "michael", "linda", "william", "elizabeth", "david", "barbara", "richard", "susan", "joseph", "jessica", "thomas", "sarah", "charles", "karen"]
LAST_NAMES = ["smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis", "rodriguez", "martinez", "hernandez", "lopez", "gonzalez", "wilson", "anderson", "thomas", "taylor", "moore", "jackson", "martin"]
WORKSTATION_PREFIXES = ["ws", "lt", "desk"]
SERVER_NAMES = ["fileserver", "appserver"]
DC_NAME = "dc01"
NETWORK_DEVICE_NAMES = ["switch-core", "firewall-edge"]

DEVICE_COUNTS = [("workstation", 25), ("server", 2), ("domain_controller", 1), ("network_device", 2)]

def generate_inventory(seed: int) -> tuple[list[dict], list[dict]]:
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
    counter = 1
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

            devices.append({
                "external_id": f"device-{counter:03d}",
                "hostname": hostname,
                "device_type": device_type,
            })
            counter += 1

    return identities, devices
