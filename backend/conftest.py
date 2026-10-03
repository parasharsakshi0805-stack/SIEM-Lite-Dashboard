# Runs before any test file is loaded. Gives the app harmless fake settings so
# tests never need your real .env, a real Postgres, or a real Redis.
import os
import tempfile

# A throw-away SQLite FILE (not ":memory:"). The API tests run requests on a
# different thread, and an in-memory SQLite database is private to one thread.
os.environ.setdefault("DATABASE_URL", f"sqlite:///{os.path.join(tempfile.gettempdir(), f'siem_test_{os.getpid()}.db')}")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
