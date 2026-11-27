import os
import requests
from dotenv import load_dotenv

if __name__ == "__main__":
    load_dotenv()

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": os.getenv("ABUSEIPDB_API_KEY"),
        "Accept": "applications/json"
    }

    params = {
        "ipAddress": "8.8.8.8",
        "maxAgeInDays": 90
    }

    response = requests.get(url, headers=headers, params=params, timeout=10)
    response.raise_for_status()

    data = response.json()

    print(data["data"])
