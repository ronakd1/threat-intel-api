from simulator.inventory import generate_inventory

def test_generate_inventory_returns_expected_counts_and_device_split():
    identities, devices, leases = generate_inventory(42)

    assert len(identities) == 20
    assert len(devices) == 40

    counts = {}
    for device in devices:
        counts[device["device_type"]] = counts.get(device["device_type"], 0) + 1

    assert counts == {"workstation": 25, "server": 2, "domain_controller": 1, "network_device": 12}

def test_generate_inventory_same_seed_is_reproducible():
    first_identities, first_devices, first_leases = generate_inventory(42)
    second_identities, second_devices, second_leases = generate_inventory(42)

    assert first_identities == second_identities
    assert first_devices == second_devices
    assert first_leases == second_leases

def test_generate_inventory_different_seed_differs():
    identities_a, _, _ = generate_inventory(42)
    identities_b, _, _ = generate_inventory(43)

    assert identities_a != identities_b

def test_generate_inventory_returns_leases_and_device_mac_ownership():
    identities, devices, leases = generate_inventory(seed=42)
    assert len(leases) == len(devices)
    for device in devices:
        assert device["mac_address"]
    workstations = [d for d in devices if d["device_type"] == "workstation"]
    assert all(d["primary_identity_id"] is not None for d in workstations)
    non_workstations = [d for d in devices if d["device_type"] != "workstation"]
    assert all(d["primary_identity_id"] is None for d in non_workstations)

def test_generate_inventory_leases_cover_the_full_simulated_period():
    _, devices, leases = generate_inventory(seed=42)
    device_macs = {d["mac_address"] for d in devices}
    assert {lease["mac"] for lease in leases} == device_macs
    for lease in leases:
        assert lease["leased_at"] < lease["expires_at"]

def test_generate_inventory_places_devices_in_school_vlans():
    _, devices, _ = generate_inventory(42)
    by_type = lambda t: [d for d in devices if d["device_type"] == t]
    assert all(d["ip"].startswith("10.10.10.") for d in by_type("server") + by_type("domain_controller"))
    assert {d["ip"].rsplit(".", 1)[0] for d in by_type("workstation")} == {"10.10.20", "10.10.30"}
    assert all(d["ip"].startswith("10.10.99.") for d in by_type("network_device"))
    assert len({d["ip"] for d in devices}) == len(devices)

def test_generate_inventory_has_real_meraki_gear():
    _, devices, _ = generate_inventory(42)
    gear = {d["hostname"]: d["model"] for d in devices if d["device_type"] == "network_device"}
    assert gear["mx-edge"] == "MX250" and gear["ms-core-01"] == "MS425"
    assert sorted(h for h in gear if h.startswith("ms-access-")) == [f"ms-access-0{i}" for i in range(1, 5)]
    assert sorted(h for h in gear if h.startswith("mr-ap-")) == [f"mr-ap-0{i}" for i in range(1, 7)]
    assert "switch-core" not in gear and "firewall-edge" not in gear

def test_generate_inventory_keeps_endpoint_hostnames_stable():
    # AD/Defender generators rng.choice over these - they must not shift
    _, devices, _ = generate_inventory(42)
    endpoints = [d["hostname"] for d in devices if d["device_type"] in ("workstation", "server", "domain_controller")]
    assert len(endpoints) == 28 and endpoints[-1] == "dc01" and endpoints[-3] == "fileserver-026"
