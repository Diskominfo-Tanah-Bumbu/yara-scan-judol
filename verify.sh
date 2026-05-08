#!/bin/bash
# YARA Judol - Verifikasi & Investigasi False Positive
# Usage:
#   verify.sh <file>            -- scan + tampilkan konteks string
#   verify.sh --fp <file>       -- tandai sebagai false positive & tambah ke whitelist
#   verify.sh --diff <file>     -- bandingkan dengan backup terbaru
#   verify.sh --stat <file>     -- tampilkan info file (mtime, size, owner)

RULES_DIR="/opt/yara-judol"
WHITELIST="$RULES_DIR/whitelist.conf"
BACKUP_BASE="/home/dkisp4_2/backups"

usage() {
    echo "Usage:"
    echo "  verify.sh <file>              Scan + tampilkan string yang trigger"
    echo "  verify.sh --fp <file>         Tambah ke whitelist (false positive)"
    echo "  verify.sh --diff <file>       Diff dengan backup terbaru"
    echo "  verify.sh --stat <file>       Info file (waktu modifikasi, owner)"
    exit 1
}

[ $# -eq 0 ] && usage

case "$1" in
    --fp)
        [ -z "$2" ] && usage
        filepath="$2"
        echo "# FP ditambahkan $(date '+%Y-%m-%d') - $filepath" >> "$WHITELIST"
        echo "$filepath" >> "$WHITELIST"
        echo "[OK] Ditambahkan ke whitelist: $filepath"
        ;;

    --diff)
        [ -z "$2" ] && usage
        filepath="$2"
        filename=$(basename "$filepath")

        # Cari backup terbaru
        backup_file=$(find "$BACKUP_BASE" -name "$filename" -type f 2>/dev/null | sort -r | head -1)

        if [ -z "$backup_file" ]; then
            echo "[!] Backup tidak ditemukan untuk: $filename"
            echo "    Cari manual di: $BACKUP_BASE"
            exit 1
        fi

        echo "Membandingkan:"
        echo "  Current: $filepath"
        echo "  Backup : $backup_file ($(stat -c '%y' "$backup_file" | cut -d. -f1))"
        echo "---"
        diff --color=always "$backup_file" "$filepath" | head -80
        ;;

    --stat)
        [ -z "$2" ] && usage
        filepath="$2"
        if [ ! -f "$filepath" ]; then
            echo "[!] File tidak ada: $filepath"
            exit 1
        fi
        echo "=== Info File ==="
        stat "$filepath"
        echo ""
        echo "=== Owner & Permissions ==="
        ls -la "$filepath"
        echo ""
        echo "=== MD5 Hash ==="
        md5sum "$filepath"
        ;;

    *)
        # Default: scan + tampilkan string yang trigger
        filepath="$1"
        if [ ! -f "$filepath" ]; then
            echo "[!] File tidak ada: $filepath"
            exit 1
        fi

        echo "=== YARA Scan: $filepath ==="
        echo ""

        result=$(yara -s "$RULES_DIR"/*.yar "$filepath" 2>/dev/null)

        if [ -z "$result" ]; then
            echo "[OK] Tidak ada deteksi YARA"
        else
            echo "[!] DETEKSI:"
            echo "$result"
            echo ""
            echo "=== Konteks String (20 karakter sekitar match) ==="
            # Tampilkan rule yang match
            rules_matched=$(echo "$result" | grep -v "^0x" | awk '{print $1}' | sort -u)
            for rule in $rules_matched; do
                echo "--- Rule: $rule ---"
                yara -s "$RULES_DIR"/*.yar "$filepath" 2>/dev/null | grep "^0x" | head -10
                break
            done
            echo ""
            echo "=== Stat File ==="
            stat "$filepath" | grep -E "Modify|Change|Size"
            echo ""
            echo "Untuk tambah ke whitelist : $0 --fp $filepath"
            echo "Untuk diff dengan backup  : $0 --diff $filepath"
        fi
        ;;
esac
