"""Yapay zekâ sağlayıcıları. Hepsi aynı arayüzü uygular; uygulamanın geri kalanı hangi
modelin kullanıldığını bilmez.

- yerel  : Varsayılan. Dil modeli kullanmaz, internete çıkmaz; açıklamayı bilgi tabanından
           şablonla üretir. İnternet veya API anahtarı olmadan da panel tam çalışır.
- ollama : Bu bilgisayarda çalışan yerel bir dil modeli (veri makineden çıkmaz).
- gemini : Google Gemini API. Veri dışarı gider; bu yüzden sadece maskelenmiş veri gönderilir
           ve günlük istek sınırı uygulanır. Ücretsiz katmanda Google gönderilen içeriği ürün
           geliştirmede kullanabilir: gerçek kurum verisiyle kullanmadan önce koşulları okuyun.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .bilgi import Teknik

ONEM_METNI = {
    "kritik": "Kritik: saldırının başarılı olmuş olabileceğini gösteriyor, hemen ilgilenilmeli.",
    "yuksek": "Yüksek: aktif bir saldırı girişimi, aynı gün incelenmeli.",
    "orta": "Orta: şüpheli ama tek başına başarılı bir saldırı göstermiyor, bağlamla "
            "değerlendirilmeli.",
    "dusuk": "Düşük: bilgi amaçlı, toplu olarak gözden geçirilebilir.",
}


class SaglayiciHatasi(RuntimeError):
    pass


@dataclass
class AciklamaIstegi:
    sistem: str
    istem: str
    alarm: dict  # maskelenmiş alarm bilgileri
    baglam: list[Teknik] = field(default_factory=list)
    kanit: list[str] = field(default_factory=list)  # maskelenmiş log satırları


class Saglayici:
    ad = "temel"
    harici = False  # True ise veri bu makineden çıkar (günlük sınır uygulanır)
    model = "-"

    def uret(self, istek: AciklamaIstegi) -> str:
        raise NotImplementedError


class YerelSaglayici(Saglayici):
    ad = "yerel"
    model = "bilgi-tabani-sablonu"

    def uret(self, istek: AciklamaIstegi) -> str:
        a = istek.alarm
        ana = istek.baglam[0] if istek.baglam else None
        satirlar = ["Ne oldu?", f"{a['ozet']}."]
        if a.get("kural_aciklama"):
            satirlar.append(f"Kural: {a['kural_aciklama']}")
        if ana:
            satirlar.append(f"Bu davranış [{ana.id}] {ana.ad} tekniğiyle örtüşüyor "
                            f"(taktik: {ana.taktik}). {ana.ozet}")
        satirlar += ["", "Neden önemli?", ONEM_METNI.get(a["onem"], a["onem"])]
        if ana and ana.belirtiler:
            satirlar.append("Bu tekniğin tipik belirtileri:")
            satirlar += [f"- {b}" for b in ana.belirtiler]
        satirlar += ["", "Yanlış alarm olabilir mi?"]
        satirlar += [f"- {y}" for y in (ana.yanlis_alarm if ana else [])] or ["- Bilinmiyor."]
        satirlar += ["", "Önerilen adımlar"]
        satirlar += [f"{i}. {m}" for i, m in enumerate(ana.mudahale if ana else [], 1)]
        if ana and ana.onlem:
            satirlar += ["", "Kalıcı önlemler"] + [f"- {o}" for o in ana.onlem]
        digerleri = [f"[{t.id}] {t.ad}" for t in istek.baglam[1:]]
        if digerleri:
            satirlar += ["", "İlişkili teknikler: " + ", ".join(digerleri)]
        satirlar += ["", "Not: Bu açıklama dil modeli kullanılmadan, bilgi tabanındaki kayıtlardan "
                     "şablonla üretildi."]
        return "\n".join(satirlar)


def _post_json(url: str, govde: dict, basliklar: dict, zaman_asimi: int = 45) -> dict:
    istek = urllib.request.Request(url, data=json.dumps(govde).encode("utf-8"), method="POST",
                                   headers={"Content-Type": "application/json", **basliklar})
    try:
        with urllib.request.urlopen(istek, timeout=zaman_asimi) as yanit:  # noqa: S310
            return json.loads(yanit.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise SaglayiciHatasi(f"Sağlayıcı HTTP {e.code} döndürdü") from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise SaglayiciHatasi(f"Sağlayıcıya ulaşılamadı: {getattr(e, 'reason', e)}") from None


class GeminiSaglayici(Saglayici):
    ad = "gemini"
    harici = True
    ADRES = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    def __init__(self, anahtar: str, model: str = "gemini-2.5-flash"):
        if not anahtar:
            raise SaglayiciHatasi("GEMINI_API_KEY tanımlı değil")
        self._anahtar, self.model = anahtar, model

    def uret(self, istek: AciklamaIstegi) -> str:
        veri = _post_json(
            self.ADRES.format(model=self.model),
            {"systemInstruction": {"parts": [{"text": istek.sistem}]},
             "contents": [{"role": "user", "parts": [{"text": istek.istem}]}],
             "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1200}},
            # anahtar URL'ye değil başlığa konur, böylece erişim loglarına düşmez
            {"x-goog-api-key": self._anahtar})
        try:
            parcalar = veri["candidates"][0]["content"]["parts"]
            return "".join(p.get("text", "") for p in parcalar).strip()
        except (KeyError, IndexError, TypeError):
            raise SaglayiciHatasi("Gemini beklenmeyen bir yanıt döndürdü") from None


class OllamaSaglayici(Saglayici):
    ad = "ollama"

    def __init__(self, adres: str = "http://127.0.0.1:11434", model: str = "llama3.1"):
        self.adres, self.model = adres.rstrip("/"), model

    def uret(self, istek: AciklamaIstegi) -> str:
        veri = _post_json(f"{self.adres}/api/chat",
                          {"model": self.model, "stream": False, "options": {"temperature": 0.2},
                           "messages": [{"role": "system", "content": istek.sistem},
                                        {"role": "user", "content": istek.istem}]}, {}, 120)
        try:
            return veri["message"]["content"].strip()
        except (KeyError, TypeError):
            raise SaglayiciHatasi("Ollama beklenmeyen bir yanıt döndürdü") from None


def saglayici_sec(ad: str | None = None) -> Saglayici:
    ad = (ad or os.environ.get("NOBETCI_AI_SAGLAYICI") or "yerel").lower()
    if ad == "yerel":
        return YerelSaglayici()
    if ad == "gemini":
        return GeminiSaglayici(os.environ.get("GEMINI_API_KEY", ""),
                               os.environ.get("NOBETCI_GEMINI_MODEL", "gemini-2.5-flash"))
    if ad == "ollama":
        return OllamaSaglayici(os.environ.get("NOBETCI_OLLAMA_ADRES", "http://127.0.0.1:11434"),
                               os.environ.get("NOBETCI_OLLAMA_MODEL", "llama3.1"))
    raise SaglayiciHatasi(f"Bilinmeyen sağlayıcı: {ad} (yerel, ollama, gemini)")
