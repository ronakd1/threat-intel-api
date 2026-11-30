from sysmon_adapter import process_entries

REAL_NETWORK_CONNECTION_XML = '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>3</EventID><Version>5</Version><Level>4</Level><Task>3</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2026-11-29T22:43:06.322014000Z"/><EventRecordID>417</EventRecordID><Correlation/><Execution ProcessID="47259" ThreadID="47259"/><Channel>Linux-Sysmon/Operational</Channel><Computer>rdxps</Computer><Security UserId="0"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2026-11-29 19:29:02.403</Data><Data Name="ProcessGuid">{510af719-a068-6b0c-50f5-350500000000}</Data><Data Name="ProcessId">17865</Data><Data Name="Image">curl</Data><Data Name="User">ronak-dhamsania</Data><Data Name="Protocol">tcp</Data><Data Name="Initiated">true</Data><Data Name="SourceIsIpv6">false</Data><Data Name="SourceIp">10.0.0.5</Data><Data Name="SourceHostname">-</Data><Data Name="SourcePort">51234</Data><Data Name="SourcePortName">-</Data><Data Name="DestinationIsIpv6">false</Data><Data Name="DestinationIp">104.26.13.38</Data><Data Name="DestinationHostname">-</Data><Data Name="DestinationPort">443</Data><Data Name="DestinationPortName">-</Data></EventData></Event>'

PROCESS_CREATE_XML = '<Event><System><Provider Name="Linux-Sysmon"/><EventID>1</EventID><TimeCreated SystemTime="2026-11-29T22:43:06.322014000Z"/><Computer>rdxps</Computer></System><EventData></EventData></Event>'

def test_valid_network_connection_entry_gets_submitted():
    entries = [{"__CURSOR": "c1", "MESSAGE": REAL_NETWORK_CONNECTION_XML}]

    to_submit, skipped = process_entries(entries)

    assert len(to_submit) == 1
    assert skipped == 0
    cursor, fields = to_submit[0]
    assert fields["destination_ip"] == "104.26.13.38"

def test_non_network_connection_entry_is_ignored_not_skipped():
    entries = [{"__CURSOR": "c1", "MESSAGE": PROCESS_CREATE_XML}]

    to_submit, skipped = process_entries(entries)

    assert to_submit == []
    assert skipped == 0

def test_entry_with_none_message_is_skipped_not_fatal():
    entries = [{"__CURSOR": "c1", "MESSAGE": None}]

    to_submit, skipped = process_entries(entries)

    assert to_submit == []
    assert skipped == 1

def test_entry_with_malformed_xml_is_skipped_not_fatal():
    entries = [{"__CURSOR": "c1", "MESSAGE": "<Event><Unclosed"}]

    to_submit, skipped = process_entries(entries)

    assert to_submit == []
    assert skipped == 1

def test_one_bad_entry_does_not_block_good_entries_in_the_same_batch():
    entries = [
        {"__CURSOR": "c1", "MESSAGE": None},
        {"__CURSOR": "c2", "MESSAGE": REAL_NETWORK_CONNECTION_XML},
    ]

    to_submit, skipped = process_entries(entries)

    assert len(to_submit) == 1
    assert skipped == 1
