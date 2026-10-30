"""Application configuration, loaded from environment variables."""

from dataclasses import dataclass
import os


@dataclass(frozen=True)
class Settings:
    mysql_host: str = os.getenv("OPENEMR_DB_HOST", "localhost")
    mysql_port: int = int(os.getenv("OPENEMR_DB_PORT", "3306"))
    mysql_database: str = os.getenv("OPENEMR_DB_NAME", "openemr")
    mysql_user: str = os.getenv("OPENEMR_DB_USER", "root")
    mysql_password: str = os.getenv("OPENEMR_DB_PASSWORD", "RootPasswordSeguro123!")
    cors_origins: tuple[str, ...] = tuple(
        item.strip() for item in os.getenv("CORS_ORIGINS", "*").split(",") if item.strip()
    )
    max_scan_limit: int = int(os.getenv("MAX_SCAN_LIMIT", "1000"))


settings = Settings()
