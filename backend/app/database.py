from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine, insert
from sqlalchemy.orm import Session, sessionmaker

from .models import Base, Tunnel


DEFAULT_TUNNEL = {
    "name": "示例隧道",
    "ssh_target": "root@remote.example.com",
    "ssh_port": None,
    "remote_bind_host": "127.0.0.1",
    "remote_port": 15432,
    "target_host": "service.example.com",
    "target_port": 5432,
    "identity_file": None,
    "server_alive_interval": 30,
    "server_alive_count_max": 3,
    "connect_timeout": 10,
    "auto_reconnect": True,
    "auto_start": False,
    "auto_clean_conflict": False,
}


class Database:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
        self.engine = create_engine(
            f"sqlite:///{path}",
            connect_args={"check_same_thread": False, "timeout": 10},
        )
        self.session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False, class_=Session
        )
        with self.engine.begin() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            columns = {column[1] for column in connection.exec_driver_sql("PRAGMA table_info(tunnels)")}
            if not columns:
                Base.metadata.create_all(connection)
                connection.execute(insert(Tunnel).values(**DEFAULT_TUNNEL))
            if columns and "manually_stopped" not in columns:
                connection.exec_driver_sql(
                    "ALTER TABLE tunnels ADD COLUMN manually_stopped BOOLEAN NOT NULL DEFAULT 0"
                )
            if columns and "auto_clean_conflict" not in columns:
                connection.exec_driver_sql(
                    "ALTER TABLE tunnels ADD COLUMN auto_clean_conflict BOOLEAN NOT NULL DEFAULT 0"
                )
            if columns and "display_order" not in columns:
                connection.exec_driver_sql(
                    "ALTER TABLE tunnels ADD COLUMN display_order INTEGER NOT NULL DEFAULT 0"
                )
                connection.exec_driver_sql(
                    "WITH ordered AS ("
                    "  SELECT id, ROW_NUMBER() OVER (ORDER BY created_at, id) - 1 AS position"
                    "  FROM tunnels"
                    ") UPDATE tunnels SET display_order = ("
                    "  SELECT position FROM ordered WHERE ordered.id = tunnels.id"
                    ")"
                )
        if path.exists():
            os.chmod(path, 0o600)

    def session(self) -> Session:
        return self.session_factory()

