"""Demo settings module. All values are fake."""
import os

DB_PASSWORD = os.environ.get("DB_PASSWORD")  # read from the environment: fine
ADMIN_PASSWORD = "changeme"  # placeholder: not reported
SMTP_PASSWORD = "Tr0ub4dor&3-fake-demo"  # hard-coded: reported
API_TIMEOUT = 30
