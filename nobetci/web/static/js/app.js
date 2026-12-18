/* Nöbetçi paneli – tek sayfalık arayüz.
 *
 * GÜVENLİK KURALI: Bu dosyada innerHTML / outerHTML / insertAdjacentHTML kullanılmaz.
 * Bir SIEM saldırı içeren metinleri (ör. <script> yükleri) gösterir; tüm veriler
 * textContent ile yazılır, böylece tarayıcı onları asla kod olarak çalıştırmaz.
 * Access token sadece bellekte tutulur (localStorage'a yazılmaz).
 */
"use strict";

(() => {
  // ------------------------------------------------------------------ durum
  const durum = { token: null, kullanici: null, soket: null, okunmamis: 0, grafikler: [], harita: null, canli: null };
  const ROL_SIRA = ["izleyici", "analist", "admin"];
  const ONEMLER = ["kritik", "yuksek", "orta", "dusuk"];
  const ONEM_AD = { kritik: "Kritik", yuksek: "Yüksek", orta: "Orta", dusuk: "Düşük" };
  const RENK = { kritik: "#ff4d5e", yuksek: "#ff8c42", orta: "#f2c14e", dusuk: "#4da3ff" };
  const DURUM_AD = {
    acik: "Açık", inceleniyor: "İnceleniyor",
    kapatildi_gercek: "Kapatıldı · gerçek saldırı", kapatildi_yanlis: "Kapatıldı · yanlış alarm",
  };
  const TIP_AD = { esik: "Eşik", desen: "Desen", eslesme: "Eşleşme", saat: "Saat", sirali: "Sıralı" };
  const ISLEM_AD = {
    giris: "Giriş", giris_basarisiz: "Başarısız giriş", giris_engellendi: "Giriş engellendi",
    cikis: "Çıkış", alarm_guncelle: "Alarm güncelleme", not_ekle: "Not ekleme",
    kural_guncelle: "Kural değişikliği", tespit_calistir: "Tespit çalıştırma", log_yukle: "Log yükleme",
    kullanici_ekle: "Kullanıcı ekleme", kullanici_guncelle: "Kullanıcı güncelleme",
    canli_baslat: "Canlı akış başlatma", canli_durdur: "Canlı akış durdurma",
    ai_aciklama: "Yapay zekâ açıklaması",
  };

  const $uygulama = document.getElementById("uygulama");
  const $bildirimler = document.getElementById("bildirimler");

  // ------------------------------------------------------------------ DOM yardımcısı
  // h("div", {class: "x", onclick: fn}, "metin", altEleman) – metinler her zaman text node olur.
  function h(etiket, ozellikler, ...cocuklar) {
    const el = document.createElement(etiket);
    for (const [ad, deger] of Object.entries(ozellikler || {})) {
      if (deger === null || deger === undefined || deger === false) continue;
      if (ad.startsWith("on") && typeof deger === "function") el.addEventListener(ad.slice(2), deger);
      else if (ad === "class") el.className = deger;
      else if (ad === "value") el.value = deger;
      else if (ad === "checked" || ad === "disabled" || ad === "hidden" || ad === "selected") el[ad] = Boolean(deger);
      else el.setAttribute(ad, deger === true ? "" : String(deger));
    }
    ekle(el, cocuklar);
    return el;
  }
  function ekle(el, cocuklar) {
    for (const c of cocuklar.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  function temizle(el) { el.replaceChildren(); return el; }

  // ------------------------------------------------------------------ biçimlendirme
  function tarihFmt(secenek) {
    return new Intl.DateTimeFormat("tr-TR", { timeZone: durum.kullanici?.saat_dilimi || undefined, ...secenek });
  }
  function zamanYaz(iso, kisa) {
    if (!iso) return "-";
    const d = new Date(iso);
    return kisa
      ? tarihFmt({ hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(d)
      : tarihFmt({ day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(d);
  }
  const sayiYaz = (n) => new Intl.NumberFormat("tr-TR").format(n ?? 0);
  const onemRozet = (o) => h("span", { class: `rozet ${o}` }, ONEM_AD[o] || o);
  const durumRozet = (d) => h("span", { class: `rozet durum ${d}` }, DURUM_AD[d] || d);
  const ipLink = (ip) => (ip ? h("a", { href: `#/ip/${encodeURIComponent(ip)}`, class: "mono" }, ip) : "-");
  const yetkili = (rol) => durum.kullanici && ROL_SIRA.indexOf(durum.kullanici.rol) >= ROL_SIRA.indexOf(rol);
  function mitreLink(kod) {
    if (!kod) return "-";
    const yol = kod.replace(".", "/");
    return h("a", { href: `https://attack.mitre.org/techniques/${yol}/`, target: "_blank", rel: "noopener noreferrer" }, kod);
  }
  function konumYaz(k) {
    if (!k || k.tur === "bilinmiyor") return h("span", { class: "not-yazi" }, "Konum bilinmiyor");
    if (k.tur === "ic_ag") return "İç ağ";
    return h("span", {}, k.ulke, " ", h("span", { class: "rozet simule", title: "Test IP blokları gerçek bir konuma sahip değildir; konum simülasyondan gelir." }, "Simüle konum"));
  }

  // ------------------------------------------------------------------ bildirimler
  function bildir(baslik, govde, tur = "bilgi", tikla) {
    const el = h("div", { class: `bildirim ${tur}`, role: "status" }, h("div", { class: "baslik" }, baslik), govde ? h("div", { class: "govde" }, govde) : null);
    if (tikla) el.addEventListener("click", () => { tikla(); el.remove(); });
    $bildirimler.appendChild(el);
    while ($bildirimler.children.length > 4) $bildirimler.firstChild.remove();
    setTimeout(() => el.remove(), tur === "kritik" ? 12000 : 7000);
  }

  // ------------------------------------------------------------------ API
  class ApiHatasi extends Error {
    constructor(kod, mesaj) { super(mesaj); this.kod = kod; }
  }
  function cerez(ad) {
    const parca = document.cookie.split("; ").find((c) => c.startsWith(ad + "="));
    return parca ? decodeURIComponent(parca.split("=")[1]) : null;
  }
  async function tokenYenile() {
    const csrf = cerez("csrf_refresh_token");
    if (!csrf) return false;
    const r = await fetch("/api/auth/yenile", { method: "POST", headers: { "X-CSRF-TOKEN": csrf } });
    if (!r.ok) return false;
    const veri = await r.json();
    durum.token = veri.access_token;
    durum.kullanici = veri.kullanici;
    return true;
  }
  async function api(yol, { method = "GET", govde, form, yenilendi = false } = {}) {
    const basliklar = {};
    if (durum.token) basliklar.Authorization = `Bearer ${durum.token}`;
    let body;
    if (form) body = form;
    else if (govde !== undefined) { basliklar["Content-Type"] = "application/json"; body = JSON.stringify(govde); }
    const r = await fetch(yol, { method, headers: basliklar, body });
    if (r.status === 401 && !yenilendi && durum.token) {
      if (await tokenYenile()) return api(yol, { method, govde, form, yenilendi: true });
      oturumuKapat(false);
      throw new ApiHatasi(401, "Oturum süresi doldu, tekrar giriş yapın.");
    }
    const veri = await r.json().catch(() => ({}));
    if (!r.ok) throw new ApiHatasi(r.status, veri.hata || `Sunucu hatası (${r.status})`);
    return veri;
  }
  const sorgu = (p) => new URLSearchParams(Object.entries(p).filter(([, v]) => v !== "" && v !== null && v !== undefined)).toString();

  // ------------------------------------------------------------------ oturum
  async function baslat() {
    if (await tokenYenile().catch(() => false)) uygulamayiAc();
    else girisEkrani();
  }

  function girisEkrani(mesaj) {
    soketKapat();
    const hataKutu = h("div", { class: "hata-kutu", hidden: !mesaj }, mesaj || "");
    const kullanici = h("input", { id: "kullanici", autocomplete: "username", required: true, autofocus: true });
    const sifre = h("input", { id: "sifre", type: "password", autocomplete: "current-password", required: true });
    const buton = h("button", { type: "submit" }, "Giriş yap");
    const form = h("form", { class: "kart giris-kart", onsubmit: async (e) => {
      e.preventDefault();
      buton.disabled = true;
      hataKutu.hidden = true;
      try {
        const r = await fetch("/api/auth/giris", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kullanici: kullanici.value, sifre: sifre.value }) });
        const veri = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(veri.hata || "Giriş başarısız");
        durum.token = veri.access_token;
        durum.kullanici = veri.kullanici;
        sifre.value = "";
        uygulamayiAc();
      } catch (err) {
        hataKutu.textContent = err.message;
        hataKutu.hidden = false;
      } finally { buton.disabled = false; }
    } },
      h("div", { class: "logo" }, h("div", { class: "logo-isaret" }, "N"), h("div", {}, h("div", { class: "logo-ad" }, "Nöbetçi"), h("div", { class: "logo-alt" }, "Mini SIEM · Güvenlik Paneli"))),
      hataKutu,
      h("div", { class: "alan" }, h("label", { for: "kullanici" }, "Kullanıcı adı"), kullanici),
      h("div", { class: "alan" }, h("label", { for: "sifre" }, "Şifre"), sifre),
      buton,
    );
    temizle($uygulama).appendChild(h("div", { class: "giris-zemin" }, form));
    kullanici.focus();
  }

  async function oturumuKapat(sunucuya = true) {
    if (sunucuya) {
      const csrf = cerez("csrf_refresh_token");
      await fetch("/api/auth/cikis", { method: "POST", headers: csrf ? { "X-CSRF-TOKEN": csrf } : {} }).catch(() => {});
    }
    durum.token = null;
    durum.kullanici = null;
    girisEkrani(sunucuya ? null : "Oturum süresi doldu, tekrar giriş yapın.");
  }

  // ------------------------------------------------------------------ iskelet
  const MENU = [
    { yol: "", ad: "Genel bakış", simge: "◉", rol: "izleyici" },
    { yol: "alarmlar", ad: "Alarmlar", simge: "⚠", rol: "izleyici", sayac: true },
    { yol: "olaylar", ad: "Olaylar", simge: "≡", rol: "izleyici" },
    { yol: "harita", ad: "Saldırı haritası", simge: "⌖", rol: "izleyici" },
    { yol: "kurallar", ad: "Kurallar", simge: "⚙", rol: "izleyici" },
    { yol: "yukle", ad: "Log yükle", simge: "⇪", rol: "analist" },
    { baslik: "Yönetim", rol: "admin" },
    { yol: "kullanicilar", ad: "Kullanıcılar", simge: "☺", rol: "admin" },
    { yol: "denetim", ad: "Denetim kaydı", simge: "✎", rol: "admin" },
  ];
  let $sayfa, $menu, $sayac, $canliNokta, $canliYazi, $canliCubuk;

  function uygulamayiAc() {
    $menu = h("nav", { class: "menu" });
    $sayac = h("span", { class: "sayac-rozet", hidden: true });
    for (const m of MENU) {
      if (!yetkili(m.rol)) continue;
      if (m.baslik) { $menu.appendChild(h("div", { class: "menu-baslik" }, m.baslik)); continue; }
      $menu.appendChild(h("a", { href: `#/${m.yol}`, "data-yol": m.yol }, h("span", { class: "simge" }, m.simge), m.ad, m.sayac ? $sayac : null));
    }
    $canliNokta = h("span", { class: "nokta" });
    $canliYazi = h("span", {}, "Bağlanıyor…");
    $sayfa = h("main", { class: "icerik" });
    const yan = h("aside", { class: "yan" },
      h("div", { class: "logo" }, h("div", { class: "logo-isaret" }, "N"), h("div", {}, h("div", { class: "logo-ad" }, "Nöbetçi"), h("div", { class: "logo-alt" }, "Mini SIEM"))),
      $menu,
      h("div", { class: "yan-alt" },
        h("div", { class: "canli-gosterge" }, $canliNokta, $canliYazi),
        h("div", { class: "bosluk" }),
        h("div", {}, durum.kullanici.kullanici), h("div", { class: "rol" }, `Rol: ${durum.kullanici.rol}`),
        h("div", { class: "bosluk" }),
        h("button", { class: "ikincil kucuk", onclick: () => oturumuKapat(true) }, "Çıkış yap"),
      ),
    );
    temizle($uygulama).appendChild(h("div", { class: "yerlesim" }, yan, $sayfa));
    soketBaglan();
    yonlendir();
  }

  // ------------------------------------------------------------------ canlı bağlantı
  function soketKapat() { if (durum.soket) { durum.soket.disconnect(); durum.soket = null; } }
  function soketBaglan() {
    soketKapat();
    if (typeof io !== "function") return;
    const s = io({ auth: (cb) => cb({ token: durum.token }), transports: ["websocket", "polling"] });
    durum.soket = s;
    s.on("connect", () => { $canliNokta.className = "nokta acik"; $canliYazi.textContent = "Canlı bağlantı açık"; });
    s.on("disconnect", () => { $canliNokta.className = "nokta kapali"; $canliYazi.textContent = "Bağlantı koptu"; });
    s.on("connect_error", () => { $canliNokta.className = "nokta kapali"; $canliYazi.textContent = "Bağlanılamadı"; });
    s.on("yeni_alarm", (a) => {
      durum.okunmamis += 1;
      $sayac.textContent = String(durum.okunmamis);
      $sayac.hidden = false;
      bildir(`${ONEM_AD[a.onem] || a.onem} · ${a.kural_adi}`, a.ozet, a.onem, () => { location.hash = `#/alarm/${a.id}`; });
      sayfaOlayi("yeni_alarm", a);
    });
    s.on("canli_durum", (d) => { durum.canli = d; sayfaOlayi("canli_durum", d); });
  }
  // Açık sayfa canlı olaylara tepki vermek isterse bu fonksiyonu tanımlar.
  let sayfaDinleyici = null;
  function sayfaOlayi(tur, veri) { if (sayfaDinleyici) sayfaDinleyici(tur, veri); }

  // ------------------------------------------------------------------ yönlendirme
  const ROTALAR = [
    [/^$/, sayfaGenel], [/^alarmlar$/, sayfaAlarmlar], [/^alarm\/(\d+)$/, sayfaAlarm],
    [/^olaylar$/, sayfaOlaylar], [/^ip\/(.+)$/, sayfaIp], [/^harita$/, sayfaHarita],
    [/^kurallar$/, sayfaKurallar], [/^yukle$/, sayfaYukle], [/^kullanicilar$/, sayfaKullanicilar],
    [/^denetim$/, sayfaDenetim],
  ];
  window.addEventListener("hashchange", () => { if (durum.token) yonlendir(); });

  async function yonlendir() {
    const yol = location.hash.replace(/^#\/?/, "");
    for (const g of durum.grafikler) g.destroy();
    durum.grafikler = [];
    if (durum.harita) { durum.harita.remove(); durum.harita = null; }
    sayfaDinleyici = null;
    for (const a of $menu.querySelectorAll("a")) {
      const y = a.dataset.yol;
      a.classList.toggle("aktif", y === "" ? yol === "" : yol === y || (y === "alarmlar" && yol.startsWith("alarm/")));
    }
    if (yol === "alarmlar") { durum.okunmamis = 0; $sayac.hidden = true; }
    const rota = ROTALAR.find(([re]) => re.test(yol));
    temizle($sayfa);
    if (!rota) { $sayfa.appendChild(h("div", { class: "bos-durum" }, "Sayfa bulunamadı.")); return; }
    try {
      await rota[1](...(yol.match(rota[0]).slice(1).map(decodeURIComponent)));
    } catch (err) {
      $sayfa.appendChild(h("div", { class: "hata-kutu" }, err.message || String(err)));
    }
  }

  function baslik(metin, ...sag) {
    return h("div", { class: "ust" }, h("h1", {}, metin), h("div", { class: "ust-sag" }, ...sag));
  }

  // ------------------------------------------------------------------ ortak tablo
  function tablo(sutunlar, kayitlar, satirTikla) {
    if (!kayitlar.length) return h("div", { class: "bos-durum" }, "Kayıt yok.");
    return h("div", { class: "tablo-kutu" }, h("table", {},
      h("thead", {}, h("tr", {}, sutunlar.map((s) => h("th", { class: s.sinif || null }, s.ad)))),
      h("tbody", {}, kayitlar.map((k) => h("tr", { class: satirTikla ? "tiklanir" : null, onclick: satirTikla ? (e) => { if (e.target.tagName !== "A") satirTikla(k); } : null },
        sutunlar.map((s) => h("td", { class: s.sinif || null }, s.deger(k)))))),
    ));
  }
  function sayfalama(veri, git) {
    const son = Math.max(1, Math.ceil(veri.toplam / veri.boyut));
    return h("div", { class: "sayfalama" },
      h("span", {}, `Toplam ${sayiYaz(veri.toplam)} kayıt · Sayfa ${veri.sayfa}/${son}`),
      h("span", { class: "satir" },
        h("button", { class: "ikincil kucuk", disabled: veri.sayfa <= 1, onclick: () => git(veri.sayfa - 1) }, "‹ Önceki"),
        h("button", { class: "ikincil kucuk", disabled: veri.sayfa >= son, onclick: () => git(veri.sayfa + 1) }, "Sonraki ›")));
  }

  // ------------------------------------------------------------------ Chart.js ortak ayarlar
  function grafik(canvas, ayar) {
    if (typeof Chart !== "function") return null;
    Chart.defaults.color = "#8193a8";
    Chart.defaults.borderColor = "#233246";
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    const g = new Chart(canvas, ayar);
    durum.grafikler.push(g);
    return g;
  }

  // ================================================================== SAYFALAR

  // ---------- Genel bakış
  async function sayfaGenel() {
    const ozet = await api("/api/ozet");
    const canliKutu = h("div", { class: "satir" });
    $sayfa.appendChild(baslik("Genel bakış", canliKutu));
    if (ozet.bos) {
      $sayfa.appendChild(h("div", { class: "kart bos-durum" }, "Henüz veri yok. ", yetkili("analist") ? h("a", { href: "#/yukle" }, "Log yükleyin") : null, " veya canlı akışı başlatın."));
      canliKontrol(canliKutu);
      return;
    }
    $sayfa.appendChild(h("p", { class: "not-yazi" }, `Son 24 saat (son olaya göre): ${zamanYaz(ozet.pencere.baslangic)} – ${zamanYaz(ozet.pencere.bitis)}`));
    const kritik = ozet.onem_dagilimi.kritik || 0;
    $sayfa.appendChild(h("div", { class: "izgara izgara-4" },
      h("div", { class: "kart sayi-kart" }, h("div", { class: "deger" }, sayiYaz(ozet.olay_sayisi)), h("div", { class: "etiket" }, "Olay"),
        h("div", { class: "not-yazi" }, Object.entries(ozet.log_turleri).map(([t, n]) => `${t}: ${sayiYaz(n)}`).join(" · "))),
      h("div", { class: "kart sayi-kart" }, h("div", { class: "deger" }, sayiYaz(ozet.alarm_sayisi)), h("div", { class: "etiket" }, "Alarm")),
      h("div", { class: "kart sayi-kart uyari" }, h("div", { class: "deger" }, sayiYaz(ozet.acik_alarm)), h("div", { class: "etiket" }, "Açık / incelenen alarm")),
      h("div", { class: "kart sayi-kart kritik" }, h("div", { class: "deger" }, sayiYaz(kritik)), h("div", { class: "etiket" }, "Kritik alarm")),
    ));
    $sayfa.appendChild(h("div", { class: "bosluk" }));
    const saatlikCanvas = h("canvas", {});
    const onemCanvas = h("canvas", {});
    $sayfa.appendChild(h("div", { class: "izgara izgara-3-1" },
      h("div", { class: "kart" }, h("h2", {}, "Saatlik olay ve alarm"), h("div", { class: "grafik-kutu" }, saatlikCanvas)),
      h("div", { class: "kart" }, h("h2", {}, "Önem dağılımı"), h("div", { class: "grafik-kutu" }, onemCanvas)),
    ));
    grafik(saatlikCanvas, {
      data: {
        labels: ozet.saatlik.map((s) => s.saat.slice(6)),
        datasets: [
          { type: "bar", label: "Olay", data: ozet.saatlik.map((s) => s.olay), backgroundColor: "rgba(46,196,182,.45)", yAxisID: "y" },
          { type: "line", label: "Alarm", data: ozet.saatlik.map((s) => s.alarm), borderColor: RENK.kritik, backgroundColor: RENK.kritik, tension: .3, yAxisID: "y2" },
        ],
      },
      options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        scales: { y: { beginAtZero: true, title: { display: true, text: "Olay" } }, y2: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false }, ticks: { precision: 0 }, title: { display: true, text: "Alarm" } } } },
    });
    grafik(onemCanvas, {
      type: "doughnut",
      data: { labels: ONEMLER.map((o) => ONEM_AD[o]), datasets: [{ data: ONEMLER.map((o) => ozet.onem_dagilimi[o] || 0), backgroundColor: ONEMLER.map((o) => RENK[o]), borderWidth: 0 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } }, cutout: "62%" },
    });
    $sayfa.appendChild(h("div", { class: "bosluk" }));
    const sonAlarmlar = h("div", {});
    $sayfa.appendChild(h("div", { class: "izgara izgara-3-1" },
      h("div", { class: "kart" }, h("h2", {}, "Son alarmlar"), sonAlarmlar),
      h("div", { class: "kart" }, h("h2", {}, "En çok saldıran 5 IP"), tablo([
        { ad: "IP", deger: (x) => ipLink(x.ip) },
        { ad: "Konum", deger: (x) => konumYaz(x.konum) },
        { ad: "Alarm", sinif: "sag", deger: (x) => h("span", {}, onemRozet(x.en_yuksek_onem), " ", String(x.alarm)) },
      ], ozet.en_cok_saldiran)),
    ));
    const alarmTablosu = (liste) => temizle(sonAlarmlar).appendChild(alarmlarTablosu(liste, true));
    alarmTablosu(ozet.son_alarmlar);
    canliKontrol(canliKutu);
    let liste = ozet.son_alarmlar;
    sayfaDinleyici = (tur, veri) => {
      if (tur === "yeni_alarm") {
        liste = [veri, ...liste].slice(0, 8);
        alarmTablosu(liste);
        sonAlarmlar.querySelector("tbody tr")?.classList.add("yanip-son");
      }
      if (tur === "canli_durum") canliKontrol(canliKutu, veri);
    };
  }

  async function canliKontrol(kutu, d) {
    d = d || durum.canli || (await api("/api/canli").catch(() => null));
    if (!d) return;
    durum.canli = d;
    const cubuk = h("div", { class: "ilerleme", title: "Canlı akış ilerlemesi" }, h("div", {}));
    cubuk.firstChild.style.width = `${Math.round((d.ilerleme || 0) * 100)}%`;
    const yazi = d.calisiyor
      ? `Canlı akış: ${zamanYaz(d.simule_saat, true)} · ${d.yeni_alarm} yeni alarm`
      : d.toplam ? `Canlı akış bitti/durdu · ${d.yeni_alarm} yeni alarm` : "Canlı akış kapalı";
    const dugme = yetkili("admin")
      ? h("button", { class: d.calisiyor ? "tehlike kucuk" : "kucuk", onclick: async () => {
        try { canliKontrol(kutu, await api("/api/canli", { method: "POST", govde: { islem: d.calisiyor ? "durdur" : "baslat" } })); } catch (e) { bildir("Hata", e.message, "kritik"); }
      } }, d.calisiyor ? "Durdur" : "Canlı akışı başlat")
      : null;
    temizle(kutu).append(...[h("span", { class: "not-yazi" }, yazi), d.calisiyor || d.toplam ? cubuk : null, dugme].filter(Boolean));
  }

  function alarmlarTablosu(kayitlar, kisa) {
    const sutunlar = [
      { ad: "#", deger: (a) => String(a.id) },
      { ad: "Önem", deger: (a) => onemRozet(a.onem) },
      { ad: "Kural", deger: (a) => a.kural_adi },
      { ad: "Özet", deger: (a) => a.ozet },
      { ad: "İlk görülme", deger: (a) => zamanYaz(a.ilk, kisa) },
    ];
    if (!kisa) {
      sutunlar.splice(3, 0, { ad: "IP", deger: (a) => ipLink(a.src_ip) });
      sutunlar.push({ ad: "Olay", sinif: "sag", deger: (a) => sayiYaz(a.olay_sayisi) },
        { ad: "Durum", deger: (a) => durumRozet(a.durum) }, { ad: "Atanan", deger: (a) => a.atanan || "-" });
    }
    return tablo(sutunlar, kayitlar, (a) => { location.hash = `#/alarm/${a.id}`; });
  }

  // ---------- Alarmlar
  async function sayfaAlarmlar() {
    const kurallar = await api("/api/kurallar");
    const f = {
      durum: h("select", {}, h("option", { value: "" }, "Tüm durumlar"), h("option", { value: "acik,inceleniyor" }, "Açık + inceleniyor"), Object.entries(DURUM_AD).map(([k, v]) => h("option", { value: k }, v))),
      onem: h("select", {}, h("option", { value: "" }, "Tüm önemler"), ONEMLER.map((o) => h("option", { value: o }, `En az ${ONEM_AD[o]}`))),
      kural: h("select", {}, h("option", { value: "" }, "Tüm kurallar"), kurallar.map((k) => h("option", { value: k.id }, k.ad))),
      ip: h("input", { type: "text", placeholder: "IP adresi" }),
      q: h("input", { type: "search", placeholder: "Özette ara" }),
    };
    const sonuc = h("div", {});
    const yukle = async (sayfa = 1) => {
      const veri = await api(`/api/alarmlar?${sorgu({ durum: f.durum.value, onem: f.onem.value, kural: f.kural.value, ip: f.ip.value.trim(), q: f.q.value.trim(), sayfa, boyut: 25 })}`);
      temizle(sonuc).append(alarmlarTablosu(veri.kayitlar, false), sayfalama(veri, yukle));
    };
    for (const el of Object.values(f)) el.addEventListener(el.tagName === "SELECT" ? "change" : "input", () => yukle(1));
    $sayfa.append(baslik("Alarmlar"), h("div", { class: "kart" }, h("div", { class: "filtreler" }, Object.values(f)), sonuc));
    await yukle();
    sayfaDinleyici = (tur) => { if (tur === "yeni_alarm") yukle(1); };
  }

  // ---------- Alarm detayı
  async function sayfaAlarm(id) {
    const a = await api(`/api/alarmlar/${id}`);
    $sayfa.appendChild(h("div", { class: "not-yazi" }, h("a", { href: "#/alarmlar" }, "‹ Alarmlar")));
    $sayfa.appendChild(h("div", { class: "detay-baslik" }, h("h1", {}, `#${a.id} ${a.kural_adi}`), onemRozet(a.onem), durumRozet(a.durum)));
    $sayfa.appendChild(h("p", {}, a.ozet));

    const islemler = h("div", { class: "kart" }, h("h2", {}, "İnceleme"));
    if (yetkili("analist")) {
      const durumSec = h("select", {}, Object.entries(DURUM_AD).map(([k, v]) => h("option", { value: k, selected: k === a.durum }, v)));
      const atananSec = h("select", {}, h("option", { value: "" }, "Atanmamış"));
      api("/api/kullanicilar").then((liste) => {
        for (const k of liste) if (k.rol !== "izleyici" && k.aktif !== false) atananSec.appendChild(h("option", { value: k.kullanici, selected: k.kullanici === a.atanan }, `${k.kullanici} (${k.rol})`));
      }).catch(() => {});
      const mesaj = h("div", { class: "basari-kutu", hidden: true });
      islemler.append(
        h("div", { class: "alan" }, h("label", {}, "Durum"), durumSec),
        h("div", { class: "alan" }, h("label", {}, "Atanan analist"), atananSec),
        h("button", { onclick: async () => {
          try {
            await api(`/api/alarmlar/${a.id}`, { method: "PATCH", govde: { durum: durumSec.value, atanan: atananSec.value || null } });
            mesaj.textContent = "Kaydedildi."; mesaj.hidden = false;
            setTimeout(yonlendir, 600);
          } catch (e) { bildir("Kaydedilemedi", e.message, "kritik"); }
        } }, "Kaydet"), mesaj);
    } else {
      islemler.append(h("p", { class: "not-yazi" }, "İzleyici rolü alarmları değiştiremez."), h("p", {}, "Atanan: ", a.atanan || "-"));
    }

    $sayfa.appendChild(h("div", { class: "izgara izgara-3-1" },
      h("div", { class: "kart" }, h("h2", {}, "Ayrıntılar"), h("dl", { class: "bilgi-liste" },
        h("dt", {}, "Kural"), h("dd", {}, h("code", {}, a.kural)),
        h("dt", {}, "Açıklama"), h("dd", {}, a.kural_aciklama || "-"),
        h("dt", {}, "MITRE ATT&CK"), h("dd", {}, mitreLink(a.mitre)),
        h("dt", {}, "Kaynak IP"), h("dd", {}, ipLink(a.src_ip)),
        h("dt", {}, "Konum"), h("dd", {}, konumYaz(a.konum)),
        h("dt", {}, "Kullanıcı"), h("dd", {}, a.user || "-"),
        h("dt", {}, "Zaman aralığı"), h("dd", {}, `${zamanYaz(a.ilk)} → ${zamanYaz(a.son, true)}`),
        h("dt", {}, "Olay sayısı"), h("dd", {}, sayiYaz(a.olay_sayisi)),
      )),
      islemler,
    ));
    $sayfa.appendChild(h("div", { class: "bosluk" }));

    $sayfa.appendChild(aiKarti(a));
    $sayfa.appendChild(h("div", { class: "bosluk" }));

    const notlar = h("div", {}, a.notlar.length ? a.notlar.map(notKutusu) : h("p", { class: "not-yazi" }, "Henüz not yok."));
    const notKart = h("div", { class: "kart" }, h("h2", {}, "Analist notları"), notlar);
    if (yetkili("analist")) {
      const metin = h("textarea", { maxlength: "2000", placeholder: "Bulgularınızı yazın…" });
      notKart.append(metin, h("div", { class: "bosluk" }), h("button", { onclick: async () => {
        if (!metin.value.trim()) return;
        try {
          const n = await api(`/api/alarmlar/${a.id}/not`, { method: "POST", govde: { metin: metin.value } });
          if (!notlar.querySelector(".not")) temizle(notlar);
          notlar.appendChild(notKutusu(n));
          metin.value = "";
        } catch (e) { bildir("Not eklenemedi", e.message, "kritik"); }
      } }, "Not ekle"));
    }
    $sayfa.appendChild(notKart);
    $sayfa.appendChild(h("div", { class: "bosluk" }));
    $sayfa.appendChild(h("div", { class: "kart" }, h("h2", {}, `Kanıt log satırları (${a.kanit.length})`), tablo([
      { ad: "Kaynak", deger: (e) => h("span", { class: "mono" }, `${e.kaynak}:${e.satir}`) },
      { ad: "Zaman", deger: (e) => zamanYaz(e.zaman, true) },
      { ad: "Ham satır", sinif: "ham", deger: (e) => e.raw },
    ], a.kanit)));
  }
  // ---------- Yapay zekâ açıklaması (Paket 3)
  function aiKarti(a) {
    const govde = h("div", {}, h("p", { class: "not-yazi" }, "Yükleniyor…"));
    const sag = h("div", { class: "satir" });
    const kart = h("div", { class: "kart" }, h("div", { class: "kart-baslik" }, h("h2", {}, "Yapay zekâ açıklaması"), sag), govde);
    let mevcut = { var: false };

    const goster = (s) => {
      mevcut = s;
      temizle(govde);
      if (!s.var) {
        govde.appendChild(h("p", { class: "not-yazi" }, yetkili("analist")
          ? "Bu alarm için henüz açıklama yok. Açıklama; MITRE ATT&CK bilgi tabanından ilgili teknikler bulunarak ve IP, kullanıcı, sunucu adları maskelenerek üretilir."
          : "Bu alarm için henüz açıklama üretilmemiş (analist üretebilir)."));
        return;
      }
      govde.append(
        h("div", { class: "ai-metin" }, s.metin),
        s.dogrulanmamis.length ? h("div", { class: "hata-kutu" }, `Bilgi tabanında olmayan teknik numaraları geçiyor, elle doğrulayın: ${s.dogrulanmamis.join(", ")}`) : null,
        h("div", { class: "ai-kaynak" }, h("span", { class: "not-yazi" }, "Dayandığı kaynaklar: "),
          s.kaynaklar.map((k) => h("a", { class: "etiket-kutu", href: k.url, target: "_blank", rel: "noopener noreferrer" }, `${k.id} ${k.ad}`))),
        h("div", { class: "not-yazi" }, [s.saglayici, s.model, zamanYaz(s.zaman), s.olusturan, s.onbellekten ? "önbellekten" : null].filter(Boolean).join(" · ")),
        h("details", { class: "ai-gonderilen" },
          h("summary", {}, s.harici ? "Dış servise gönderilen (maskeli) veriyi göster" : "Kullanılan (maskeli) veriyi göster"),
          h("pre", {}, s.gonderilen)),
      );
    };

    const dugmeler = (durumBilgi) => {
      temizle(sag);
      sag.appendChild(durumBilgi.hazir
        ? h("span", { class: `rozet ${durumBilgi.harici ? "orta" : "dusuk"}`, title: durumBilgi.harici ? "Veri maskelenerek dış servise gönderilir" : "Veri bu bilgisayardan çıkmaz" },
          durumBilgi.harici ? `Dış servis: ${durumBilgi.saglayici}` : `${durumBilgi.saglayici === "yerel" ? "Yerel şablon" : durumBilgi.saglayici} · veri dışarı çıkmaz`)
        : h("span", { class: "rozet kritik" }, "Yapılandırma hatası"));
      if (durumBilgi.gunluk_limit) sag.appendChild(h("span", { class: "not-yazi" }, `Bugün ${durumBilgi.gunluk_kullanim}/${durumBilgi.gunluk_limit}`));
      if (!yetkili("analist") || !durumBilgi.hazir) return;
      const dugme = h("button", { class: mevcut.var ? "ikincil kucuk" : "kucuk", onclick: async () => {
        dugme.disabled = true;
        dugme.textContent = "Üretiliyor…";
        try {
          goster(await api(`/api/alarmlar/${a.id}/aciklama`, { method: "POST", govde: { yenile: mevcut.var } }));
        } catch (e) { bildir("Açıklama üretilemedi", e.message, "kritik"); }
        dugmeler(await api("/api/ai/durum").catch(() => durumBilgi));
      } }, mevcut.var ? "Yeniden üret" : "Açıkla");
      sag.appendChild(dugme);
    };

    (async () => {
      const [durumBilgi, son] = await Promise.all([api("/api/ai/durum"), api(`/api/alarmlar/${a.id}/aciklama`)]);
      goster(son);
      dugmeler(durumBilgi);
      if (!durumBilgi.hazir) govde.prepend(h("div", { class: "hata-kutu" }, durumBilgi.hata));
      if (durumBilgi.uyari) govde.prepend(h("div", { class: "bilgi-kutu" }, durumBilgi.uyari));
    })().catch((e) => temizle(govde).appendChild(h("div", { class: "hata-kutu" }, e.message)));
    return kart;
  }

  function notKutusu(n) {
    return h("div", { class: "not" }, h("div", { class: "ust-bilgi" }, `${n.kullanici} · ${zamanYaz(n.zaman)}`), h("div", { class: "metin" }, n.metin));
  }

  // ---------- Olaylar
  async function sayfaOlaylar() {
    const f = {
      log_type: h("select", {}, h("option", { value: "" }, "Tüm loglar"), ["ssh", "web", "windows"].map((t) => h("option", { value: t }, t))),
      event_type: h("select", {}, h("option", { value: "" }, "Tüm olay türleri"), ["ssh_failed", "ssh_success", "ssh_invalid_user", "http_request", "win_logon_failed", "win_logon_success", "win_user_created", "win_group_member_added"].map((t) => h("option", { value: t }, t))),
      ip: h("input", { type: "text", placeholder: "IP adresi" }),
      q: h("input", { type: "search", placeholder: "Ham satırda ara" }),
    };
    const sonuc = h("div", {});
    const yukle = async (sayfa = 1) => {
      const veri = await api(`/api/olaylar?${sorgu({ log_type: f.log_type.value, event_type: f.event_type.value, ip: f.ip.value.trim(), q: f.q.value.trim(), sayfa, boyut: 50 })}`);
      temizle(sonuc).append(tablo([
        { ad: "Zaman", deger: (e) => zamanYaz(e.zaman) },
        { ad: "Tür", deger: (e) => h("span", { class: "etiket-kutu" }, e.event_type) },
        { ad: "IP", deger: (e) => ipLink(e.src_ip) },
        { ad: "Kullanıcı / yol", deger: (e) => e.path || e.user || "-" },
        { ad: "Ham satır", sinif: "ham", deger: (e) => e.raw },
      ], veri.kayitlar), sayfalama(veri, yukle));
    };
    let zamanlayici;
    for (const el of Object.values(f)) el.addEventListener(el.tagName === "SELECT" ? "change" : "input", () => { clearTimeout(zamanlayici); zamanlayici = setTimeout(() => yukle(1), 250); });
    $sayfa.append(baslik("Olaylar"), h("div", { class: "kart" }, h("div", { class: "filtreler" }, Object.values(f)), sonuc));
    await yukle();
  }

  // ---------- IP detayı
  async function sayfaIp(ip) {
    const d = await api(`/api/ip/${encodeURIComponent(ip)}`);
    $sayfa.appendChild(baslik(`IP: ${d.ip}`));
    $sayfa.appendChild(h("div", { class: "izgara izgara-2" },
      h("div", { class: "kart" }, h("h2", {}, "Özet"), h("dl", { class: "bilgi-liste" },
        h("dt", {}, "Konum"), h("dd", {}, konumYaz(d.konum)),
        h("dt", {}, "Olay sayısı"), h("dd", {}, sayiYaz(d.olay_sayisi)),
        h("dt", {}, "İlk görülme"), h("dd", {}, zamanYaz(d.ilk)),
        h("dt", {}, "Son görülme"), h("dd", {}, zamanYaz(d.son)),
        h("dt", {}, "Olay türleri"), h("dd", {}, Object.entries(d.olay_turleri).map(([t, n]) => h("span", { class: "etiket-kutu" }, `${t}: ${n}`))),
        h("dt", {}, "Tetiklenen kurallar"), h("dd", {}, Object.keys(d.kurallar).length ? Object.entries(d.kurallar).map(([t, n]) => h("span", { class: "etiket-kutu" }, `${t} ×${n}`)) : "-"),
      )),
      h("div", { class: "kart" }, h("h2", {}, `Alarmlar (${d.alarmlar.length})`), alarmlarTablosu(d.alarmlar, true)),
    ));
    $sayfa.appendChild(h("div", { class: "bosluk" }));
    $sayfa.appendChild(h("div", { class: "kart" }, h("h2", {}, `Zaman çizelgesi (ilk ${d.olaylar.length} olay)`), tablo([
      { ad: "Zaman", deger: (e) => zamanYaz(e.zaman) },
      { ad: "Tür", deger: (e) => h("span", { class: "etiket-kutu" }, e.event_type) },
      { ad: "Ham satır", sinif: "ham", deger: (e) => e.raw },
    ], d.olaylar)));
  }

  // ---------- Harita
  async function sayfaHarita() {
    const veri = await api("/api/harita");
    const kutu = h("div", { id: "harita" });
    $sayfa.append(baslik("Saldırı haritası"),
      h("div", { class: "bilgi-kutu" }, "Simülasyondaki saldırgan adresleri belgelendirme için ayrılmış test bloklarından (RFC 5737) seçilir ve gerçek bir konuma sahip değildir. Haritadaki konumlar bu yüzden ", h("strong", {}, "simüledir"), ". ", veri.konumsuz ? `Konumu bilinmeyen veya iç ağdaki ${veri.konumsuz} adres gösterilmiyor.` : ""),
      h("div", { class: "kart" }, kutu, h("div", { class: "lejant" }, ONEMLER.map((o) => h("span", { class: o }, ONEM_AD[o])))));
    if (typeof L === "undefined") { kutu.appendChild(h("div", { class: "bos-durum" }, "Harita kütüphanesi yüklenemedi.")); return; }
    const harita = L.map(kutu, { worldCopyJump: true }).setView([30, 20], 2);
    durum.harita = harita;
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", { maxZoom: 8, attribution: "© OpenStreetMap katkıda bulunanlar" }).addTo(harita);
    for (const n of veri.noktalar) {
      const popup = h("div", {},
        h("div", {}, h("strong", {}, n.ip), " ", onemRozet(n.en_yuksek_onem)),
        h("div", {}, `${n.konum.ulke} (simüle) · ${n.alarm} alarm`),
        h("div", { class: "not-yazi" }, n.kurallar.join(", ")),
        h("a", { href: `#/ip/${encodeURIComponent(n.ip)}` }, "IP ayrıntıları ›"));
      L.circleMarker([n.konum.enlem, n.konum.boylam], {
        radius: 6 + Math.min(10, n.alarm * 2), color: RENK[n.en_yuksek_onem], fillColor: RENK[n.en_yuksek_onem], fillOpacity: .55, weight: 2,
      }).bindPopup(popup).addTo(harita);
    }
  }

  // ---------- Kurallar
  async function sayfaKurallar() {
    const kurallar = await api("/api/kurallar");
    const admin = yetkili("admin");
    const tespitDugme = yetkili("analist") ? h("button", { class: "ikincil", onclick: async (e) => {
      e.target.disabled = true;
      try { const r = await api("/api/tespit", { method: "POST" }); bildir("Tespit tamamlandı", `${r.yeni_alarm} yeni alarm`); } catch (err) { bildir("Hata", err.message, "kritik"); }
      e.target.disabled = false;
    } }, "Tespiti yeniden çalıştır") : null;
    $sayfa.append(baslik("Kurallar", tespitDugme),
      h("div", { class: "bilgi-kutu" }, "Kurallar ", h("code", {}, "rules/"), " klasöründeki YAML dosyalarından gelir. Panelden yapılan değişiklikler dosyaları değiştirmez; veritabanında saklanır ve denetim kaydına yazılır.", admin ? "" : " Değişiklik yapmak için admin yetkisi gerekir."));
    $sayfa.appendChild(h("div", { class: "kart" }, tablo([
      { ad: "Kural", deger: (k) => h("div", {}, h("div", {}, h("strong", {}, k.ad)), h("div", { class: "not-yazi" }, k.aciklama), h("code", { class: "not-yazi" }, k.dosya)) },
      { ad: "Tip", deger: (k) => TIP_AD[k.tip] || k.tip },
      { ad: "Önem", deger: (k) => onemRozet(k.onem) },
      { ad: "MITRE", deger: (k) => mitreLink(k.mitre) },
      { ad: "Alarm", sinif: "sag", deger: (k) => h("a", { href: "#/alarmlar", onclick: () => setTimeout(() => { const s = $sayfa.querySelectorAll("select")[2]; if (s) { s.value = k.id; s.dispatchEvent(new Event("change")); } }, 400) }, String(k.alarm_sayisi)) },
      { ad: "Ayarlar", deger: (k) => kuralAyar(k, admin) },
    ], kurallar)));
  }
  function kuralAyar(k, admin) {
    const aktif = h("input", { type: "checkbox", checked: k.aktif, disabled: !admin, title: "Aktif" });
    const esik = k.esik !== null ? h("input", { type: "number", min: "1", max: "10000", value: k.esik, disabled: !admin, title: "Eşik" }) : null;
    const pencere = k.pencere_sn !== null ? h("input", { type: "number", min: "1", max: "86400", value: k.pencere_sn, disabled: !admin, title: "Pencere (sn)" }) : null;
    for (const el of [esik, pencere]) if (el) el.style.width = "84px";
    const kaydet = admin ? h("button", { class: "kucuk", onclick: async () => {
      const govde = { aktif: aktif.checked };
      if (esik) govde.esik = Number(esik.value);
      if (pencere) govde.pencere_sn = Number(pencere.value);
      try { await api(`/api/kurallar/${encodeURIComponent(k.id)}`, { method: "PATCH", govde }); bildir("Kural kaydedildi", `${k.ad}. Etkisini görmek için tespiti yeniden çalıştırın.`); } catch (e) { bildir("Kaydedilemedi", e.message, "kritik"); }
    } }, "Kaydet") : null;
    return h("div", { class: "satir" },
      h("label", { class: "satir" }, aktif, "Aktif"),
      esik ? h("label", { class: "satir" }, "Eşik", esik) : null,
      pencere ? h("label", { class: "satir" }, "Pencere (sn)", pencere) : null,
      kaydet,
      k.degistiren ? h("span", { class: "not-yazi" }, `Son değişiklik: ${k.degistiren}`) : null);
  }

  // ---------- Log yükleme
  async function sayfaYukle() {
    const girdi = h("input", { type: "file", accept: ".log,.txt,.csv", hidden: true });
    const tur = h("select", {}, h("option", { value: "" }, "Otomatik tanı"), h("option", { value: "ssh" }, "SSH (auth.log)"), h("option", { value: "apache" }, "Apache/Nginx erişim logu"), h("option", { value: "windows" }, "Windows güvenlik CSV"));
    const sonuc = h("div", {});
    const kaynaklar = h("div", {});
    const alan = h("div", { class: "birak-alani", tabindex: "0", role: "button" }, h("div", { class: "logo-ad" }, "⇪"), "Log dosyasını buraya sürükleyin veya seçmek için tıklayın", h("div", { class: "not-yazi" }, ".log, .txt, .csv · en fazla 20 MB"));
    const gonder = async (dosya) => {
      if (!dosya) return;
      const form = new FormData();
      form.append("dosya", dosya);
      if (tur.value) form.append("tur", tur.value);
      temizle(sonuc).appendChild(h("div", { class: "bilgi-kutu" }, `${dosya.name} yükleniyor ve analiz ediliyor…`));
      try {
        const r = await api("/api/yukle", { method: "POST", form });
        temizle(sonuc).appendChild(h("div", { class: "basari-kutu" }, `${r.dosya} (${r.tur}): ${sayiYaz(r.olay)} olay okundu, ${r.ilgisiz} ilgisiz satır, ${r.okunamayan} satır okunamadı. ${r.yeni_alarm} yeni alarm üretildi.`));
        if (r.okunamayan_ornekler.length) sonuc.appendChild(tablo([{ ad: "Satır", deger: (x) => String(x.satir) }, { ad: "Okunamayan içerik", sinif: "ham", deger: (x) => x.metin }], r.okunamayan_ornekler));
        kaynakListesi();
      } catch (e) { temizle(sonuc).appendChild(h("div", { class: "hata-kutu" }, e.message)); }
      girdi.value = "";
    };
    alan.addEventListener("click", () => girdi.click());
    alan.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") girdi.click(); });
    alan.addEventListener("dragover", (e) => { e.preventDefault(); alan.classList.add("uzerinde"); });
    alan.addEventListener("dragleave", () => alan.classList.remove("uzerinde"));
    alan.addEventListener("drop", (e) => { e.preventDefault(); alan.classList.remove("uzerinde"); gonder(e.dataTransfer.files[0]); });
    girdi.addEventListener("change", () => gonder(girdi.files[0]));
    const kaynakListesi = async () => {
      const liste = await api("/api/kaynaklar");
      temizle(kaynaklar).appendChild(tablo([
        { ad: "Dosya", deger: (k) => k.ad }, { ad: "Tür", deger: (k) => k.tur },
        { ad: "Olay", sinif: "sag", deger: (k) => sayiYaz(k.olay) }, { ad: "Okunamayan", sinif: "sag", deger: (k) => sayiYaz(k.okunamayan) },
        { ad: "Yüklenme", deger: (k) => zamanYaz(k.zaman) },
      ], liste));
    };
    $sayfa.append(baslik("Log yükle"),
      h("div", { class: "kart" }, h("div", { class: "filtreler" }, h("label", {}, "Log türü: "), tur), alan, girdi, h("div", { class: "bosluk" }), sonuc),
      h("div", { class: "bosluk" }), h("div", { class: "kart" }, h("h2", {}, "Yüklenen kaynaklar"), kaynaklar));
    await kaynakListesi();
  }

  // ---------- Kullanıcılar (admin)
  async function sayfaKullanicilar() {
    const liste = await api("/api/kullanicilar");
    const ad = h("input", { placeholder: "kullanıcı adı", autocomplete: "off" });
    const sifre = h("input", { type: "password", placeholder: "şifre (en az 10 karakter)", autocomplete: "new-password" });
    const rol = h("select", {}, ROL_SIRA.map((r) => h("option", { value: r, selected: r === "analist" }, r)));
    const mesaj = h("div", {});
    $sayfa.append(baslik("Kullanıcılar"),
      h("div", { class: "kart" }, h("h2", {}, "Yeni kullanıcı"), mesaj, h("div", { class: "filtreler" }, ad, sifre, rol, h("button", { onclick: async () => {
        try {
          await api("/api/kullanicilar", { method: "POST", govde: { kullanici: ad.value.trim(), sifre: sifre.value, rol: rol.value } });
          sifre.value = "";
          yonlendir();
        } catch (e) { temizle(mesaj).appendChild(h("div", { class: "hata-kutu" }, e.message)); }
      } }, "Oluştur"))),
      h("div", { class: "bosluk" }),
      h("div", { class: "kart" }, tablo([
        { ad: "Kullanıcı", deger: (k) => k.kullanici },
        { ad: "Rol", deger: (k) => { const s = h("select", { disabled: k.id === durum.kullanici.id }, ROL_SIRA.map((r) => h("option", { value: r, selected: r === k.rol }, r))); s.addEventListener("change", () => kullaniciGuncelle(k, { rol: s.value })); return s; } },
        { ad: "Durum", deger: (k) => h("button", { class: k.aktif ? "ikincil kucuk" : "kucuk", disabled: k.id === durum.kullanici.id, onclick: () => kullaniciGuncelle(k, { aktif: !k.aktif }) }, k.aktif ? "Devre dışı bırak" : "Etkinleştir") },
        { ad: "Son giriş", deger: (k) => zamanYaz(k.son_giris) },
        { ad: "Oluşturma", deger: (k) => zamanYaz(k.olusturma) },
      ], liste)));
  }
  async function kullaniciGuncelle(k, govde) {
    try { await api(`/api/kullanicilar/${k.id}`, { method: "PATCH", govde }); bildir("Kullanıcı güncellendi", k.kullanici); } catch (e) { bildir("Hata", e.message, "kritik"); }
    yonlendir();
  }

  // ---------- Denetim kaydı (admin)
  async function sayfaDenetim() {
    const islem = h("select", {}, h("option", { value: "" }, "Tüm işlemler"), Object.entries(ISLEM_AD).map(([k, v]) => h("option", { value: k }, v)));
    const sonuc = h("div", {});
    const yukle = async (sayfa = 1) => {
      const veri = await api(`/api/denetim?${sorgu({ islem: islem.value, sayfa, boyut: 50 })}`);
      temizle(sonuc).append(tablo([
        { ad: "Zaman", deger: (d) => zamanYaz(d.zaman) },
        { ad: "Kullanıcı", deger: (d) => d.kullanici || "-" },
        { ad: "İşlem", deger: (d) => h("span", { class: "etiket-kutu" }, ISLEM_AD[d.islem] || d.islem) },
        { ad: "Hedef", deger: (d) => d.hedef || "-" },
        { ad: "Ayrıntı", deger: (d) => d.detay || "-" },
        { ad: "IP", deger: (d) => h("span", { class: "mono" }, d.ip || "-") },
      ], veri.kayitlar), sayfalama(veri, yukle));
    };
    islem.addEventListener("change", () => yukle(1));
    $sayfa.append(baslik("Denetim kaydı"), h("div", { class: "kart" }, h("div", { class: "filtreler" }, islem), sonuc));
    await yukle();
  }

  // ------------------------------------------------------------------ başlat
  baslat();
})();
