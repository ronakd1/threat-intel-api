import gzip
from datetime import date
from pathlib import Path
import requests
from config import GEOIP_CSV_PATH
import geoip
from database import backfill_indicator_countries

# DB-IP IP to Country Lite, CC BY 4.0 - the UI credits "IP geolocation by DB-IP" wherever it's shown
URL = "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"

def _months():
    today = date.today()
    previous = date(today.year - 1, 12, 1) if today.month == 1 else date(today.year, today.month - 1, 1)
    return [today.strftime("%Y-%m"), previous.strftime("%Y-%m")]

def fetch():
    for month in _months():
        response = requests.get(URL.format(month=month), timeout=60)
        if response.status_code == 404:
            continue
        response.raise_for_status()
        path = Path(GEOIP_CSV_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(gzip.decompress(response.content))
        # locate everything already in the db, not just indicators inserted from now on
        geoip.reset()
        backfill_indicator_countries()
        return path
    raise RuntimeError("no DB-IP country lite file for this or last month")

if __name__ == "__main__":
    print(f"wrote {fetch()}")
