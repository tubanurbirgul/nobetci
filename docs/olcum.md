| Kural | Alarm | Doğru | Yanlış | Precision | Recall | Not |
|---|---:|---:|---:|---:|---:|---|
| `ssh_brute_force` | 3 | 3 | 0 | 1.00 | 0.75 | Kaçırılan: S02 Yavaş brute-force |
| `ssh_password_spraying` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `brute_sonrasi_basarili_giris` | 2 | 2 | 0 | 1.00 | 1.00 |  |
| `mesai_disi_giris` | 3 | 2 | 1 | 0.67 | 1.00 | Yanlış alarm: Y01 Gece nöbetindeki admin girişi |
| `sql_injection` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `xss` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `path_traversal` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `dizin_tarama` | 2 | 1 | 1 | 0.50 | 1.00 | Yanlış alarm: Y02 Arama motoru botu |
| `hassas_dosya` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `windows_brute_force` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `windows_yeni_hesap` | 2 | 1 | 1 | 0.50 | 1.00 | Yanlış alarm: Y03 IT'nin stajyere hesap açması |
| `windows_yonetici_grubu` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| **Tüm kurallar** | 19 | 16 | 3 | 0.84 | 0.94 |  |
