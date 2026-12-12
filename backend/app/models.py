from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship, declarative_base
from sqlalchemy.sql import func

Base = declarative_base()


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String, index=True)  # wazuh, suricata, cloud, identity, email, custom
    title = Column(String)
    severity = Column(String)  # low, medium, high, critical
    status = Column(String, default="new")  # new, triaged, assigned, closed
    event_time = Column(DateTime(timezone=True))
    raw_event = Column(Text)  # JSON blob of the original telemetry
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True)

    case = relationship("Case", back_populates="alerts")


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    status = Column(String, default="open")  # open, in-progress, closed
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    alerts = relationship("Alert", back_populates="case")


class Entity(Base):
    __tablename__ = "entities"

    id = Column(Integer, primary_key=True, index=True)
    type = Column(String, index=True)  # ip, domain, user, host, file, email
    value = Column(String, index=True)


class Indicator(Base):
    __tablename__ = "indicators"

    id = Column(Integer, primary_key=True, index=True)
    type = Column(String)
    value = Column(String)
    source = Column(String)  # misp, otx, virustotal, abuseipdb
    score = Column(Integer, default=0)
