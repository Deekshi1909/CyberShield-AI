"""SQLAlchemy database engine and session management (PostgreSQL primary)."""

from __future__ import annotations

from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import settings

Base = declarative_base()


def create_db_engine(database_url: str | None = None):
    url = database_url or settings.DATABASE_URL
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(
        url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


engine = create_db_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from app.database import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    # Safe additive column migrations for existing PostgreSQL / SQLite databases
    migrations = [
        ("network_traffic_records", "evidence_source", "VARCHAR(32) NOT NULL DEFAULT 'SIMULATION'"),
        ("network_traffic_records", "sensor_interface", "VARCHAR(128)"),
        ("network_traffic_records", "evidence_details", "JSON"),
        ("security_alerts", "evidence_source", "VARCHAR(32) NOT NULL DEFAULT 'SIMULATION'"),
        ("security_alerts", "evidence_details", "JSON"),
    ]
    with engine.begin() as conn:
        dialect = engine.dialect.name
        for table, col, col_def in migrations:
            if dialect == "postgresql":
                conn.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {col_def}")
                )
            elif dialect == "sqlite":
                existing = [
                    r[1] for r in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
                ]
                if col not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))


def check_db_health() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
