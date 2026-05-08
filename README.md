# YARA Scan Judol — OPD Tanah Bumbu

Koleksi YARA rules + skrip otomasi untuk mendeteksi konten **judi online (judol)**, backdoor PHP, dan teknik **Black SEO** yang menarget website pemerintah daerah.

> Dikembangkan oleh **Diskominfo Tanah Bumbu** berdasarkan ruleset [TangerangKota-CSIRT](https://github.com/INFOKOM-KI/yara-scan-judol), dengan tambahan sistem otomasi, real-time monitoring, dan manajemen false positive.

---

## Isi Repository

| File | Keterangan |
|------|------------|
| `judol_keywords_.yar` | Deteksi kata kunci slot/togel/casino (score 60–80) |
| `judol_php_backdoor_.yar` | Deteksi PHP eval/base64 + konten judol (score 80–95) |
| `judol_blackseo_inject_.yar` | Hidden link, htaccess redirect, iframe tersembunyi (score 75–85) |
| `judol_wordpress_.yar` | Plugin palsu, theme inject, akun WP dikompromis (score 80–90) |
| `judol_javascript_inject_.yar` | JS redirect ter-obfuskasi, UA cloaking (score 75–90) |
| `scan-judol.sh` | Skrip scan harian otomatis (cocok untuk cron job) |
| `inotify-watcher.sh` | Real-time monitor via inotify — deteksi < 1 detik |
| `verify.sh` | Tool investigasi & manajemen false positive |
| `whitelist.conf` | Daftar path yang dikecualikan (false positive) |

---

## Cara Install

### 1. Prasyarat

```bash
# YARA engine
sudo apt install yara

# inotify-tools (untuk real-time monitoring)
sudo apt install inotify-tools
```

### 2. Clone Repository

```bash
sudo git clone https://github.com/Diskominfo-Tanah-Bumbu/yara-scan-judol.git /opt/yara-judol
sudo chmod +x /opt/yara-judol/*.sh
```

### 3. Sesuaikan Konfigurasi

Edit variabel di bagian atas `scan-judol.sh` dan `inotify-watcher.sh`:

```bash
WEB_BASE="/path/ke/direktori/web"   # direktori root semua website
ALERT_EMAIL="admin@domain.go.id"    # email penerima alert
```

---

## Penggunaan

### Scan Manual Sekali Jalan

```bash
# Scan semua direktori web
sudo /opt/yara-judol/scan-judol.sh

# Scan satu file spesifik + lihat string yang trigger
/opt/yara-judol/verify.sh /var/www/html/wp-content/uploads/shell.php
```

### Scan Terjadwal (Cron)

```bash
# Tambah ke crontab — scan setiap hari jam 05:00
crontab -e
```

```
0 5 * * * /opt/yara-judol/scan-judol.sh >> /var/log/yara-judol/cron.log 2>&1
```

### Real-Time Monitoring (inotify)

```bash
# Setup sebagai systemd service
sudo tee /etc/systemd/system/yara-judol-watcher.service > /dev/null << 'EOF'
[Unit]
Description=YARA Judol inotify Real-Time Watcher
After=network.target

[Service]
Type=simple
User=root
ExecStart=/opt/yara-judol/inotify-watcher.sh
Restart=always
RestartSec=10
StandardOutput=null
StandardError=append:/var/log/yara-judol/watcher.log

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now yara-judol-watcher
sudo systemctl status yara-judol-watcher
```

---

## Menangani False Positive

```bash
# Lihat string mana yang trigger + konteks
/opt/yara-judol/verify.sh /path/to/file.php

# Bandingkan dengan backup
/opt/yara-judol/verify.sh --diff /path/to/file.php

# Cek waktu modifikasi & hash file
/opt/yara-judol/verify.sh --stat /path/to/file.php

# Tandai sebagai false positive & tambah ke whitelist
/opt/yara-judol/verify.sh --fp /path/to/file.php
```

Edit `whitelist.conf` untuk menambah pattern exclusion secara manual:

```
# Contoh — exclude plugin backup Duplicator Pro
*/duplicator*/installer/dup-installer/assets/build/js/*
```

---

## Interpretasi Score

| Score | Prioritas | Tindakan |
|-------|-----------|----------|
| 80–95 | HIGH | Investigasi & isolasi segera |
| 75–79 | MEDIUM | Verifikasi dalam 24 jam |
| 60–74 | LOW | Verifikasi konteks manual |

---

## Struktur Log

```
/var/log/yara-judol/
├── scan_YYYY-MM-DD_HH-MM-SS.log   # detail per scan
├── summary_YYYY-MM-DD.txt          # ringkasan harian
├── alert_TIMESTAMP.txt             # HIGH priority alerts
├── realtime-alerts.log             # alert inotify real-time
├── false-positive_YYYY-MM-DD.log   # file yang di-whitelist
└── watcher.log                     # log inotify service
```

---

## Keterbatasan

- Payload terenkripsi yang di-decrypt saat runtime **tidak terdeteksi** (static analysis only)
- File binary (gambar, zip) tidak di-scan
- False positive mungkin terjadi pada plugin/library pihak ketiga — gunakan `whitelist.conf`

---

## Lisensi

Rules YARA: [TangerangKota-CSIRT Detection Rule License 1.0](LICENSE)  
Skrip otomasi: MIT License

---

## Kontak

**Diskominfo Kabupaten Tanah Bumbu**  
Email: developer@tanahbumbukab.go.id  
GitHub: [Diskominfo-Tanah-Bumbu](https://github.com/Diskominfo-Tanah-Bumbu)
