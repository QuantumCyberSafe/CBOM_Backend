"""Service settings (fixture)."""
import os

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://localhost/payments")
# hard-coded key left over from a prototype (fake value for scanner fixtures)
SIGNING_KEY = "FAKEFIXTUREVALUE0123456789abcdefABCDEF"
SESSION_COOKIE_SECURE = True
