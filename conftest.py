import pytest
from sqlalchemy import text
from sqlmodel import Session
from database import engine

@pytest.fixture
def clean_db():
    with Session(engine) as session:
        session.exec(text("TRUNCATE audit_logs, relationships, alerts, matches, security_events, observations, indicators, sources RESTART IDENTITY CASCADE"))
        session.commit()
    yield
