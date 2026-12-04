from simulator.inventory import generate_inventory

def test_generate_inventory_returns_expected_counts_and_device_split():
    identities, devices = generate_inventory(42)

    assert len(identities) == 20
    assert len(devices) == 30

    counts = {}
    for device in devices:
        counts[device["device_type"]] = counts.get(device["device_type"], 0) + 1

    assert counts == {"workstation": 25, "server": 2, "domain_controller": 1, "network_device": 2}

def test_generate_inventory_same_seed_is_reproducible():
    first_identities, first_devices = generate_inventory(42)
    second_identities, second_devices = generate_inventory(42)

    assert first_identities == second_identities
    assert first_devices == second_devices

def test_generate_inventory_different_seed_differs():
    identities_a, _ = generate_inventory(42)
    identities_b, _ = generate_inventory(43)

    assert identities_a != identities_b
