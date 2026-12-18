"""WebSocket (Socket.IO): yeni alarmlar sayfa yenilenmeden panele düşer.

Bağlantı da kimlik doğrulamalıdır: istemci geçerli bir access token göndermezse bağlantı
reddedilir. Yayınlar sadece giriş yapmış istemcilerin bulunduğu "yetkili" odasına gider.
"""

from __future__ import annotations

from flask import current_app
from flask_jwt_extended import decode_token
from flask_socketio import SocketIO, join_room
from sqlalchemy.orm import Session

from ..models import User, motor_olustur
from .serialize import alarm_sozluk

socketio = SocketIO()
ODA = "yetkili"


@socketio.on("connect")
def _baglan(auth):
    token = (auth or {}).get("token") if isinstance(auth, dict) else None
    if not token:
        return False
    try:
        veri = decode_token(token)
    except Exception:  # süresi dolmuş, bozuk veya sahte token
        return False
    if veri.get("type") != "access":
        return False
    with Session(motor_olustur(current_app.config["NOBETCI_DB"])) as oturum:
        kullanici = oturum.get(User, int(veri["sub"]))
        if kullanici is None or not kullanici.active:
            return False
    join_room(ODA)
    return True


def alarmlari_yayinla(alarmlar) -> None:
    for a in alarmlar:
        socketio.emit("yeni_alarm", alarm_sozluk(a), to=ODA)
