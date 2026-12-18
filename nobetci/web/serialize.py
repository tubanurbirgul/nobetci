"""Veritabanı nesnelerini JSON'a çevirir.

Not: Log içeriği (raw, path, user_agent...) burada olduğu gibi döner. JSON güvenlidir;
XSS'e karşı koruma arayüzdedir (içerik her zaman textContent ile yazılır) ve CSP ile
desteklenir.
"""

from __future__ import annotations

from datetime import datetime

from ..models import Alert, AlertNote, AuditLog, Event


def zaman(ts: datetime | None) -> str | None:
    return ts.isoformat() + "Z" if ts else None


def olay_sozluk(e: Event) -> dict:
    return {
        "id": e.id, "zaman": zaman(e.timestamp), "log_type": e.log_type,
        "event_type": e.event_type, "src_ip": e.src_ip, "user": e.user, "actor": e.actor,
        "host": e.host, "method": e.method, "path": e.path, "status": e.status,
        "user_agent": e.user_agent, "event_id": e.event_id, "group_name": e.group_name,
        "raw": e.raw, "kaynak": e.source.name if e.source else None, "satir": e.line_no,
    }


def alarm_sozluk(a: Alert) -> dict:
    return {
        "id": a.id, "kural": a.rule_id, "kural_adi": a.rule_name, "onem": a.severity,
        "mitre": a.mitre, "src_ip": a.src_ip, "user": a.user, "ilk": zaman(a.first_seen),
        "son": zaman(a.last_seen), "olay_sayisi": a.event_count, "ozet": a.summary,
        "durum": a.status, "atanan": a.assignee.username if a.assignee else None,
        "guncelleme": zaman(a.updated_at),
    }


def not_sozluk(n: AlertNote) -> dict:
    return {"id": n.id, "metin": n.text, "kullanici": n.user.username if n.user else None,
            "zaman": zaman(n.created_at)}


def denetim_sozluk(d: AuditLog) -> dict:
    return {"id": d.id, "zaman": zaman(d.created_at), "kullanici": d.username,
            "islem": d.action, "hedef": d.target, "detay": d.detail, "ip": d.ip}
