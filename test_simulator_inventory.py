from simulator.inventory import generate_inventory

def test_generate_inventory_returns_expected_counts_and_device_split():
    identities, devices, leases = generate_inventory(42)

    assert len(identities) == 20
    assert len(devices) == 30

    counts = {}
    for device in devices:
        counts[device["device_type"]] = counts.get(device["device_type"], 0) + 1

    assert counts == {"workstation": 25, "server": 2, "domain_controller": 1, "network_device": 2}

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
