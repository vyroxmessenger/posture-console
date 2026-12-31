import os


class Settings:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-secret-change-me")
    DATABASE_URL = os.getenv(
        "DATABASE_URL", "postgresql+psycopg2://postgres:postgres@localhost:5432/posture"
    )
    TOKEN_MINUTES = int(os.getenv("TOKEN_MINUTES", "720"))
    SEED_DEMO = os.getenv("SEED_DEMO", "true").strip().lower() in ("1", "true", "yes")
    ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@example.com")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "ChangeMe123!")
    DEMO_PASSWORD = os.getenv("DEMO_PASSWORD", "")
    DEMO_USERS = os.getenv("DEMO_USERS", "false").strip().lower() in ("1", "true", "yes")
    # a public, read-only demo workspace login (viewer role, sample data only)
    PUBLIC_DEMO = os.getenv("PUBLIC_DEMO", "false").strip().lower() in ("1", "true", "yes")
    PUBLIC_DEMO_EMAIL = os.getenv("PUBLIC_DEMO_EMAIL", "demo@example.com")
    REPORTS_DIR = os.getenv("REPORTS_DIR", "/tmp/posture-reports")
    CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")
    # used to encrypt stored AWS secret keys at rest
    FERNET_KEY = os.getenv("FERNET_KEY", "")
    REGIONS = [r.strip() for r in os.getenv("SCAN_REGIONS", "us-east-1").split(",") if r.strip()]


settings = Settings()
