import os
from dotenv import load_dotenv

load_dotenv()

CLIENT_API_KEY = os.getenv("CLIENT_API_KEY")

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://tip:local_dev_password@localhost:5432/tip")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
THREATFOX_REFRESH_MINUTES = int(os.getenv("THREATFOX_REFRESH_MINUTES", "15"))

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_BLACKLIST_REFRESH_MINUTES = int(os.getenv("ABUSEIPDB_BLACKLIST_REFRESH_MINUTES", "60"))

THREATFOX_API_KEY = os.getenv("THREATFOX_API_KEY")
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"

MALWAREBAZAAR_REFRESH_MINUTES = int(os.getenv("MALWAREBAZAAR_REFRESH_MINUTES", "60"))

URLHAUS_API_KEY = os.getenv("URLHAUS_API_KEY", THREATFOX_API_KEY)
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
URLHAUS_REFRESH_MINUTES = int(os.getenv("URLHAUS_REFRESH_MINUTES", "15"))

SYSMON_ADAPTER_REFRESH_MINUTES = int(os.getenv("SYSMON_ADAPTER_REFRESH_MINUTES", "1"))

SIMULATOR_URL = os.getenv("SIMULATOR_URL", "http://localhost:8001")
AD_CONNECTOR_REFRESH_MINUTES = int(os.getenv("AD_CONNECTOR_REFRESH_MINUTES", "1"))
DEFENDER_CONNECTOR_REFRESH_MINUTES = int(os.getenv("DEFENDER_CONNECTOR_REFRESH_MINUTES", "1"))
MERAKI_CONNECTOR_REFRESH_MINUTES = int(os.getenv("MERAKI_CONNECTOR_REFRESH_MINUTES", "1"))

SPAMHAUS_REFRESH_MINUTES = int(os.getenv("SPAMHAUS_REFRESH_MINUTES", "1440"))

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY is missing")

MERAKI_ORG_ID = os.getenv("MERAKI_ORG_ID", "549236")

ORG_NAME = os.getenv("ORG_NAME", "Northwood High")
# true while connectors read the simulator rather than real vendor APIs
SIMULATED_ENVIRONMENT = os.getenv("SIMULATED_ENVIRONMENT", "true").lower() == "true"
EVENT_RETENTION_DAYS = int(os.getenv("EVENT_RETENTION_DAYS", "7"))
GEOIP_CSV_PATH = os.getenv("GEOIP_CSV_PATH", "data/dbip-country-lite.csv")
