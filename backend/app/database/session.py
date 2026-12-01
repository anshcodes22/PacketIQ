import os
import logging
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base
from backend.app.core.config import settings

logger = logging.getLogger("PacketIQ.Database")

Base = declarative_base()

def get_engine():
    db_url = settings.DATABASE_URL
    try:
        if db_url.startswith("sqlite"):
            engine = create_engine(db_url, connect_args={"check_same_thread": False})
        else:
            engine = create_engine(db_url, pool_pre_ping=True)
            # Test connection
            with engine.connect() as conn:
                pass
        return engine
    except Exception as e:
        logger.warning(f"Could not connect to primary database '{db_url}': {e}. Falling back to SQLite.")
        sqlite_fallback = "sqlite:///./data/packetiq.db"
        os.makedirs("./data", exist_ok=True)
        return create_engine(sqlite_fallback, connect_args={"check_same_thread": False})

engine = get_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def ensure_schema_migrations():
    """Apply lightweight, idempotent column migrations for existing databases."""
    try:
        inspector = inspect(engine)
        if "monitoring_sessions" in inspector.get_table_names():
            cols = {c["name"] for c in inspector.get_columns("monitoring_sessions")}
            if "agent_id" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE monitoring_sessions ADD COLUMN agent_id VARCHAR(128)"))
                logger.info("Applied schema migration: added agent_id to monitoring_sessions")
    except Exception as e:
        logger.warning(f"Schema migration check warning: {e}")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
