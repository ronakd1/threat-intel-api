import bisect
import csv
import ipaddress
import logging
from urllib.parse import urlparse
from config import GEOIP_CSV_PATH

logger = logging.getLogger(__name__)

# DB-IP "IP to Country Lite" CSV (start_ip,end_ip,country), loaded once into sorted range tables per IP version
_tables = None
_warned = False
EMPTY = {4: ([], [], []), 6: ([], [], [])}

def reset():
    global _tables, _warned
    _tables = None
    _warned = False

# a missing file is not cached: a long-running worker picks the csv up as soon as it lands
def _load():
    global _tables, _warned
    if _tables is not None:
        return _tables
    tables = {4: ([], [], []), 6: ([], [], [])}
    try:
        with open(GEOIP_CSV_PATH, newline="") as f:
            for start, end, country in csv.reader(f):
                start_ip, end_ip = ipaddress.ip_address(start), ipaddress.ip_address(end)
                starts, ends, countries = tables[start_ip.version]
                starts.append(int(start_ip))
                ends.append(int(end_ip))
                countries.append(country)
    except FileNotFoundError:
        if not _warned:
            logger.warning("geoip data missing at %s - run fetch_geoip_data.py; indicators stay unlocated", GEOIP_CSV_PATH)
            _warned = True
        return EMPTY
    _tables = tables
    return _tables

def country_for_ip(ip: str):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    starts, ends, countries = _load()[address.version]
    index = bisect.bisect_right(starts, int(address)) - 1
    if index < 0 or int(address) > ends[index] or countries[index] == "ZZ":
        return None
    return countries[index]

def country_for_indicator(type: str, value: str):
    if type in ("ipv4", "ipv6"):
        return country_for_ip(value)
    if type == "url":
        host = urlparse(value).hostname
        return country_for_ip(host) if host else None
    return None
