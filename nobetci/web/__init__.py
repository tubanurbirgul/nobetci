"""Nöbetçi web paneli (Paket 2): Flask API + WebSocket + tek sayfalık arayüz."""

from __future__ import annotations

import secrets
import warnings
from pathlib import Path

from flask import Flask, g, jsonify, request, send_from_directory
from sqlalchemy.orm import Session
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from .. import config
from ..models import motor_olustur
from . import api, auth
from .canli import CanliAkis
from .guvenlik import guvenlik_basliklari
from .soket import socketio

STATIK = Path(__file__).parent / "static"


def create_app(db_yolu: str | None = None, kural_klasoru: Path | None = None,
               jwt_gizli: str | None = None, canli_hiz: int = 300) -> Flask:
    app = Flask(__name__, static_folder=str(STATIK), static_url_path="/static")
    db = db_yolu or config.db_yolu()
    app.config.update(
        NOBETCI_DB=db,
        NOBETCI_KURALLAR=Path(kural_klasoru or config.kural_klasoru()),
        MAX_CONTENT_LENGTH=config.MAKS_YUKLEME_MB * 1024 * 1024,
        JSON_AS_ASCII=False,
    )
    gizli = jwt_gizli or config.jwt_gizli_anahtar()
    if not gizli:
        gizli = secrets.token_urlsafe(48)
        warnings.warn("NOBETCI_JWT_SECRET tanımlı değil; geçici rastgele anahtar kullanılıyor "
                      "(sunucu yeniden başlayınca oturumlar kapanır).", stacklevel=2)
    auth.jwt_ayarla(app, gizli, config.cerez_guvenli())
    guvenlik_basliklari(app)

    motor = motor_olustur(db)

    @app.before_request
    def _oturum_ac():
        g.oturum = Session(motor)

    @app.teardown_request
    def _oturum_kapat(_hata):
        oturum = g.pop("oturum", None)
        if oturum is not None:
            oturum.close()

    app.register_blueprint(auth.bp)
    app.register_blueprint(api.bp)

    @app.get("/")
    def anasayfa():
        return send_from_directory(STATIK, "index.html")

    @app.errorhandler(RequestEntityTooLarge)
    def _cok_buyuk(_e):
        return jsonify({"hata": f"Dosya en fazla {config.MAKS_YUKLEME_MB} MB olabilir"}), 413

    @app.errorhandler(HTTPException)
    def _http_hatasi(e):
        if request.path.startswith("/api/"):
            return jsonify({"hata": e.description or e.name}), e.code
        return e

    socketio.init_app(app, async_mode="threading")
    app.extensions["nobetci_canli"] = CanliAkis(db, app.config["NOBETCI_KURALLAR"], canli_hiz)
    return app


__all__ = ["create_app", "socketio"]
