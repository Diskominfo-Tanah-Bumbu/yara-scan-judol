#!/bin/bash
# YARA Judol - inotify Real-Time Watcher
# Monitor semua web dirs, scan file baru/berubah secara instan

RULES_DIR="/opt/yara-judol"
WEB_BASE="/home/dkisp4_2/apps/website"
LOG_DIR="/var/log/yara-judol"
ALERT_LOG="$LOG_DIR/realtime-alerts.log"
ALERT_EMAIL="developer@tanahbumbukab.go.id"
WHITELIST="$RULES_DIR/whitelist.conf"

# Ekstensi yang diwatch (binary/image diabaikan)
WATCH_PATTERN="\.php$|\.js$|\.html$|\.htm$|\.htaccess$|\.phtml$|\.php5$|\.php7$"

mkdir -p "$LOG_DIR"

# Load whitelist patterns into array
WHITELIST_PATTERNS=()
if [ -f "$WHITELIST" ]; then
    while IFS= read -r line; do
        [[ "$line" =~ ^#.*$ || -z "$line" ]] && continue
        WHITELIST_PATTERNS+=("$line")
    done < "$WHITELIST"
fi

is_whitelisted() {
    local filepath="$1"
    for pattern in "${WHITELIST_PATTERNS[@]}"; do
        # shellcheck disable=SC2254
        [[ "$filepath" == $pattern ]] && return 0
    done
    return 1
}

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG_DIR/watcher.log"
}

send_alert() {
    local file="$1"
    local rule="$2"
    local site="$3"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    local msg="[YARA JUDOL ALERT] $timestamp
Server  : $(hostname)
Site    : $site
File    : $file
Rule    : $rule
Action  : SEGERA INVESTIGASI - kemungkinan injeksi/backdoor judol"

    echo "$msg" | tee -a "$ALERT_LOG"
    echo "---" >> "$ALERT_LOG"

    # Kirim email jika mail tersedia
    if command -v mail &>/dev/null; then
        echo "$msg" | mail -s "[ALERT] Judol Terdeteksi: $site" "$ALERT_EMAIL"
    fi
}

scan_file() {
    local filepath="$1"

    # Skip jika bukan ekstensi yang relevan
    if ! echo "$filepath" | grep -qE "$WATCH_PATTERN"; then
        return
    fi

    # Skip jika file tidak ada lagi (deleted race condition)
    [ -f "$filepath" ] || return

    # Skip jika path masuk whitelist
    if is_whitelisted "$filepath"; then
        log "[FP-SKIP] $filepath"
        return
    fi

    # Tentukan nama site dari path
    local site
    site=$(echo "$filepath" | sed "s|$WEB_BASE/[^/]*/||" | cut -d'/' -f1)

    local result
    result=$(yara "$RULES_DIR"/*.yar "$filepath" 2>/dev/null)

    if [ -n "$result" ]; then
        local rule
        rule=$(echo "$result" | awk '{print $1}' | tr '\n' ', ' | sed 's/,$//')
        log "[DETEKSI] $filepath → $rule"
        send_alert "$filepath" "$rule" "$site"
    fi
}

# Kumpulkan semua direktori web untuk diwatch
build_watch_dirs() {
    local dirs=()
    for subtype in wordpress laravel php-native html_static codeigniter yii2 express nextjs; do
        if [ -d "$WEB_BASE/$subtype" ]; then
            dirs+=("$WEB_BASE/$subtype")
        fi
    done
    echo "${dirs[@]}"
}

WATCH_DIRS=$(build_watch_dirs)

log "=== inotify Watcher STARTED ==="
log "Watching: $WATCH_DIRS"
log "Rules   : $RULES_DIR/*.yar"
log "Email   : $ALERT_EMAIL"

# Monitor: file create, modify, move_to (attacker bisa rename file)
inotifywait -m -r \
    -e create,modify,moved_to \
    --format '%w%f' \
    $WATCH_DIRS \
    2>>"$LOG_DIR/watcher.log" |
while read -r filepath; do
    scan_file "$filepath"
done
