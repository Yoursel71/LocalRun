from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATA_DIR = Path(os.getenv("LOCALRUN_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_URL = os.getenv("LOCALRUN_DATABASE_URL", f"sqlite:///{DATA_DIR / 'localrun.db'}")


class Base(DeclarativeBase):
    pass


engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db() -> None:
    from . import models  # noqa: F401

    Base.metadata.create_all(engine)
    with engine.begin() as connection:
        columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(analyses)")}
        if "root_process_pid" not in columns:
            connection.exec_driver_sql("ALTER TABLE analyses ADD COLUMN root_process_pid INTEGER")
        # create_all does not add indexes to pre-existing SQLite tables.
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS idx_events_analysis_id ON events (analysis_id, id)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS idx_events_analysis_ts ON events (analysis_id, timestamp)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS idx_events_analysis_category ON events (analysis_id, category)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS idx_events_analysis_pid ON events (analysis_id, process_pid)")
        connection.exec_driver_sql("PRAGMA optimize")

