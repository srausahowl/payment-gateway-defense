# Payment Gateway Defense Architecture
## Panduan Edukasi Keamanan Sistem Pembayaran

> **Tujuan:** Memahami bagaimana sistem payment gateway mengenali dan mencegah serangan carding dari sisi pertahanan.

---

## 1. Algoritma Luhn (ISO/IEC 7812)

Checksum standar industri untuk validasi format nomor kartu. Ditemukan oleh Hans Peter Luhn (IBM, 1954).

### Cara Kerja

```
1. Ambil nomor kartu (16 digit), hitung dari KANAN
2. Setiap digit ke-2 (dari kanan) → kalikan 2
3. Jika hasil × 2 > 9 → kurangi 9
4. Jumlahkan SEMUA digit
5. Jika total MOD 10 = 0 → format VALID
```

### Contoh Perhitungan

```
Nomor:  4  5  3  2  8  1  7  6  0  3  1  5  6  7  4  9
Posisi: 16 15 14 13 12 11 10 9  8  7  6  5  4  3  2  1

Digit posisi genap (×2):
  4→8, 3→6, 8→16→7, 7→14→5, 0→0, 1→2, 6→12→3, 4→8

Total = 8+5+6+2+7+1+5+6+0+7+2+5+3+6+8+9 = 80
80 mod 10 = 0 ✅ Format valid
```

### Implementasi Python (untuk testing)

```python
def luhn_check(card_number: str) -> bool:
    """Validasi format nomor kartu menggunakan algoritma Luhn."""
    digits = [int(d) for d in card_number if d.isdigit()]
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0

# Test
print(luhn_check("4532817603156740"))  # False
print(luhn_check("4532817603156749"))  # True (jika valid)
```

### Limitasi Luhn

- **Bukan security tool** — ini checksum, bukan enkripsi
- **Bukan verifikasi kartu** — cuma cek format, bukan cek kartu exist/aktif
- **Sangat mudah di-generate** — siapapun bisa buat nomor yang lulus Luhn
- **Tidak memberikan informasi** tentang status kartu, saldo, atau pemilik

---

## 2. Arsitektur Defense Payment Gateway

Sistem pertahanan bekerja dalam **6 layer** yang saling melengkapi:

### Layer 1: Format Validation

Validasi dasar sebelum data dikirim ke payment network.

| Check | Fungsi | Contoh |
|-------|--------|--------|
| **Luhn** | Format checksum | 16 digit valid |
| **BIN Range** | Prefix sesuai issuer | 4xxx = Visa, 5xxx = Mastercard |
| **Length** | Panjang sesuai standar | Visa=16, Amex=15, JCB=15-16 |
| **Expiry** | Tidak expired | MM/YY >= hari ini |
| **CVV Format** | 3-4 digit | 3 digit (Visa/MC), 4 digit (Amex) |

```python
CARD_SCHEMAS = {
    "visa":       {"prefix": ["4"],            "length": [16]},
    "mastercard": {"prefix": ["51-55","2221-2720"], "length": [16]},
    "amex":       {"prefix": ["34","37"],      "length": [15]},
    "jcb":        {"prefix": ["3528-3589"],    "length": [15,16]},
}
```

### Layer 2: Velocity Checks

Deteksi pola serangan berdasarkan frekuensi dan volume.

```python
# Threshold contoh
VELOCITY_RULES = {
    "max_attempts_per_ip_per_minute": 5,
    "max_cards_per_ip_per_hour": 3,
    "max_declines_per_card_per_day": 3,
    "max_transactions_per_device_per_hour": 10,
    "cooldown_after_decline_seconds": 30,
}
```

**Red flags:**
- Banyak kartu dicoba dari 1 IP dalam waktu singkat
- Pattern sequential (nomor kartu berurutan)
- Rapid-fire submission (< 2 detik antar attempt)
- Multiple BIN dari single source

### Layer 3: BIN Intelligence

Database BIN (Bank Identification Number) untuk identifikasi issuer dan risk profiling.

```
BIN Structure:  [IIN/BIN 6-8 digit] [Account 7-9 digit] [Check digit]

Informasi dari BIN:
├── Issuing bank
├── Negara penerbit
├── Tipe kartu (debit/credit/prepaid)
├── Brand (Visa/MC/Amex/JCB)
├── Level (classic/gold/platinum)
└── Risk category
```

**Risk scoring berdasarkan BIN:**
- BIN negara ≠ IP negara → **+20 risk**
- Prepaid/gift card BIN → **+30 risk**
- BIN dari negara high-risk → **+25 risk**
- Virtual card BIN → **+15 risk**

### Layer 4: Behavioral Analysis

Analisis perilaku user untuk deteksi bot dan anomali.

```python
BEHAVIORAL_SIGNALS = {
    # Teknis
    "user_agent":        "Bot vs real browser?",
    "device_fingerprint": "Consistent atau spoofed?",
    "screen_resolution":  "Headless detection",
    "timezone":          "Match dengan IP geolocation?",
    "language":          "Match dengan negara IP?",

    # Interaksi
    "time_on_page":      "< 3 detik = bot suspect",
    "mouse_movement":    "Linear/no movement = bot",
    "typing_pattern":    "Paste vs natural typing",
    "form_fill_order":   "Sequential vs random",
    "session_depth":     "Langsung checkout = suspect",
}
```

**Bot Detection Heuristics:**
```
Risk Score += 25  if time_on_page < 3 seconds
Risk Score += 20  if no mouse_movement
Risk Score += 15  if user_agent contains "python/curl/wget"
Risk Score += 30  if canvas fingerprint missing
Risk Score += 20  if webdriver flag = true
```

### Layer 5: 3D Secure / Strong Authentication

Autentikasi dari pihak issuing bank sendiri.

```
Flow 3D Secure:
1. User input kartu
2. Gateway redirect ke ACS (Access Control Server) bank
3. Bank kirim OTP/biometric ke user
4. User verifikasi
5. Bank approve/decline
6. Gateway terima hasil
```

**Manfaat:**
- Liability shift ke issuing bank
- Verifikasi pemilik asli kartu
- Reduksi chargeback signifikan
- Wajib di banyak negara (PSD2/SCA di EU)

### Layer 6: ML Risk Scoring

Machine learning model untuk scoring transaksi.

```python
# Fitur yang digunakan model
FEATURES = {
    "transaction": ["amount", "currency", "merchant_category", "time"],
    "card":        ["bin_country", "card_type", "is_3ds", "age_days"],
    "device":      ["fingerprint", "ip_risk_score", "proxy_detected"],
    "behavior":    ["session_duration", "page_views", "typing_speed"],
    "velocity":    ["cards_last_hour", "declines_last_day", "same_ip_count"],
}

# Output
risk_score = model.predict(features)  # 0-100
decision = (
    "APPROVE" if risk_score < 30 else
    "REVIEW"  if risk_score < 70 else
    "DECLINE"
)
```

---

## 3. Implementasi Defense (Contoh Arsitektur)

```
Client Request
     │
     ▼
┌─────────────┐
│   WAF/CDN   │ ← Block known bad IPs, rate limiting
└──────┬──────┘
       ▼
┌─────────────┐
│  API Layer  │ ← Input validation, format check (Luhn, BIN, length)
└──────┬──────┘
       ▼
┌─────────────┐
│  Risk Engine│ ← Velocity + Behavioral + ML scoring
└──────┬──────┘
       ▼
┌─────────────┐
│ 3D Secure   │ ← Jika risk score medium, trigger authentication
└──────┬──────┘
       ▼
┌─────────────┐
│  Payment    │ ← Forward ke Visa/MC network
│  Network    │
└──────┬──────┘
       ▼
┌─────────────┐
│  Issuing    │ ← Bank terbitkan approve/decline
│  Bank       │
└──────┬──────┘
       ▼
   Response
```

---

## 4. Best Practices untuk Developer

### Rate Limiting

```python
# Contoh implementasi rate limiting
RATE_LIMITS = {
    "payment_attempt": {
        "per_ip":       "5/minute",
        "per_card":     "3/day",
        "per_device":   "10/hour",
        "global":       "1000/minute",
    }
}
```

### Logging & Monitoring

```python
# Log setiap attempt untuk forensic
log_entry = {
    "timestamp":     datetime.utcnow(),
    "ip":            request.remote_addr,
    "bin":           card[:6],
    "country_ip":    geo_lookup(ip),
    "country_bin":   bin_lookup(card[:6]),
    "risk_score":    calculate_risk(),
    "decision":      "approve/decline/review",
    "device_fp":     request.headers.get("X-Device-Fingerprint"),
    "velocity_hits": velocity_check_details(),
}
```

### PCI DSS Compliance

- **Never store** CVV/CVC (PCI DSS Requirement 3.2)
- **Encrypt** kartu data saat transit (TLS 1.2+)
- **Tokenize** nomor kartu untuk storage
- **Log** semua akses ke cardholder data
- **Audit** quarterly oleh QSA (Qualified Security Assessor)

---

## 5. Referensi

- [PCI DSS v4.0](https://www.pcisecuritystandards.org/document_library/)
- [OWASP Payment Security](https://owasp.org/www-project-web-security-testing-guide/)
- [Stripe Radar Documentation](https://stripe.com/docs/radar)
- [Visa Merchant Best Practices](https://usa.visa.com/merchant/small-business/3d-secure.html)
- [ISO/IEC 7812](https://www.iso.org/standard/70393.html) — Identification cards numbering system
- [Luhn Algorithm - Wikipedia](https://en.wikipedia.org/wiki/Luhn_algorithm)

---

*Dokumentasi ini untuk tujuan edukasi dan pertahanan sistem keamanan pembayaran.*
