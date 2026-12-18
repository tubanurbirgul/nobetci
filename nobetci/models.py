"""Veritabanı modelleri (SQLAlchemy 2).

SQLite kullanılır; bağlantı adresi değiştirilerek PostgreSQL'e geçilebilir.
Tüm zamanlar UTC olarak (saat dilimi bilgisi olmadan) saklanır.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship


def simdi() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class LogSource(Base):
    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    log_type: Mapped[str] = mapped_column(String(32))
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    total_lines: Mapped[int] = mapped_column(Integer, default=0)
    parsed_lines: Mapped[int] = mapped_column(Integer, default=0)
    ignored_lines: Mapped[int] = mapped_column(Integer, default=0)
    bad_lines: Mapped[int] = mapped_column(Integer, default=0)
    loaded_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)

    events: Mapped[list[Event]] = relationship(back_populates="source")


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_ts", "timestamp"),
        Index("ix_events_src_ip", "src_ip"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("log_sources.id"))
    line_no: Mapped[int] = mapped_column(Integer)
    timestamp: Mapped[datetime] = mapped_column(DateTime)
    log_type: Mapped[str] = mapped_column(String(16))
    event_type: Mapped[str] = mapped_column(String(48))
    src_ip: Mapped[str | None] = mapped_column(String(64))
    user: Mapped[str | None] = mapped_column(String(128))
    actor: Mapped[str | None] = mapped_column(String(128))
    host: Mapped[str | None] = mapped_column(String(128))
    method: Mapped[str | None] = mapped_column(String(16))
    path: Mapped[str | None] = mapped_column(Text)
    status: Mapped[int | None] = mapped_column(Integer)
    user_agent: Mapped[str | None] = mapped_column(Text)
    event_id: Mapped[int | None] = mapped_column(Integer)
    group_name: Mapped[str | None] = mapped_column(String(128))
    raw: Mapped[str] = mapped_column(Text)

    source: Mapped[LogSource] = relationship(back_populates="events")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("fingerprint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_name: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    mitre: Mapped[str] = mapped_column(String(32))
    group_key: Mapped[str] = mapped_column(String(512))
    src_ip: Mapped[str | None] = mapped_column(String(64))
    user: Mapped[str | None] = mapped_column(String(128))
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    event_count: Mapped[int] = mapped_column(Integer)
    summary: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), default="acik")
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)

    events: Mapped[list[Event]] = relationship(secondary="alert_events", order_by=Event.timestamp)
    assignee: Mapped[User | None] = relationship()
    notes: Mapped[list[AlertNote]] = relationship(order_by="AlertNote.created_at",
                                                  cascade="all, delete-orphan")


class AlertEvent(Base):
    __tablename__ = "alert_events"

    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("events.id"), primary_key=True)


# ---------------------------------------------------------------- Paket 2: panel tabloları

ALARM_DURUMLARI = ("acik", "inceleniyor", "kapatildi_gercek", "kapatildi_yanlis")
ROLLER = ("izleyici", "analist", "admin")  # artan yetki sırası


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), default="izleyici")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    last_login: Mapped[datetime | None] = mapped_column(DateTime)


class AlertNote(Base):
    __tablename__ = "alert_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)

    user: Mapped[User] = relationship()


class AuditLog(Base):
    """Denetim kaydı: panelde yapılan her önemli işlem (kim, ne zaman, neyi, nereden)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    username: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(48))
    target: Mapped[str | None] = mapped_column(String(128))
    detail: Mapped[str | None] = mapped_column(Text)
    ip: Mapped[str | None] = mapped_column(String(64))


class RuleOverride(Base):
    """Panelden yapılan kural değişiklikleri. YAML dosyaları değişmez; bu tablo üstüne yazar."""

    __tablename__ = "rule_overrides"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    active: Mapped[bool | None] = mapped_column(Boolean)
    threshold: Mapped[int | None] = mapped_column(Integer)
    window_sec: Mapped[int | None] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)
    updated_by: Mapped[str | None] = mapped_column(String(64))


# ---------------------------------------------------------------- Paket 3: yapay zekâ

class AiExplanation(Base):
    """Alarm açıklaması önbelleği. Metin maskelenmiş haliyle saklanır, gösterirken açılır.

    cache_key = sağlayıcı + model + gönderilen (maskeli) istem. Alarm değişirse (yeni olay)
    istem de değişir ve yeni bir açıklama üretilir. Harici sağlayıcı satırları günlük
    sınırı hesaplamak için de kullanılır.
    """

    __tablename__ = "ai_explanations"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    cache_key: Mapped[str] = mapped_column(String(64), index=True)
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str] = mapped_column(String(64))
    external: Mapped[bool] = mapped_column(Boolean, default=False)
    text: Mapped[str] = mapped_column(Text)
    sources: Mapped[str] = mapped_column(Text)  # JSON: kullanılan bilgi tabanı kayıtları
    prompt: Mapped[str] = mapped_column(Text)  # gönderilen maskeli istem (şeffaflık için)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, index=True)
    created_by: Mapped[str | None] = mapped_column(String(64))


_MOTORLAR: dict[str, object] = {}


def motor_olustur(db_yolu: str):
    """Her veritabanı için tek bir bağlantı havuzu oluşturur (panel birçok istek yapar)."""
    adres = db_yolu if "://" in db_yolu else f"sqlite:///{db_yolu}"
    if adres not in _MOTORLAR:
        secenekler = {"connect_args": {"timeout": 15}} if adres.startswith("sqlite") else {}
        motor = create_engine(adres, **secenekler)
        if adres.startswith("sqlite"):
            @event.listens_for(motor, "connect")
            def _sqlite_ayar(baglanti, _):
                imlec = baglanti.cursor()
                imlec.execute("PRAGMA journal_mode=WAL")  # okuma ve yazma aynı anda
                imlec.execute("PRAGMA foreign_keys=ON")
                imlec.close()
        Base.metadata.create_all(motor)
        _MOTORLAR[adres] = motor
    return _MOTORLAR[adres]


def motoru_kapat(db_yolu: str) -> None:
    adres = db_yolu if "://" in db_yolu else f"sqlite:///{db_yolu}"
    motor = _MOTORLAR.pop(adres, None)
    if motor is not None:
        motor.dispose()


def oturum_ac(db_yolu: str) -> Session:
    return Session(motor_olustur(db_yolu))
