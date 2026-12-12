"""Playbook run history models."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class PlaybookRun(Base):
    __tablename__ = "playbook_runs"

    id = Column(String, primary_key=True)
    playbook_id = Column(String, index=True)
    alert_id = Column(Integer, nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    results = Column(Text)  # JSON list of step results

    def to_dict(self):
        return {
            "id": self.id,
            "playbook_id": self.playbook_id,
            "alert_id": self.alert_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "results": json.loads(self.results) if self.results else [],
        }
