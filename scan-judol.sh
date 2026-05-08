#!/bin/bash
# YARA Judol Scanner v2 - OPD Tanah Bumbu
# Covers: WordPress, Laravel, CodeIgniter, PHP-Native, Static HTML, Yii2, Next.js, Express

RULES_DIR="/opt/yara-judol"
COMPILED_RULES="$RULES_DIR/compiled.yarc"
WEB_BASE="/home/dkisp4_2/apps/website"
LOG_DIR="/var/log/yara-judol"
WHITELIST="$RULES_DIR/whitelist.conf"
DATE=$(date +%Y-%m-%d)
TIMESTAMP=$(date +%Y-%m-%d_%H-%M-%S)
LOG_FILE="$LOG_DIR/scan_$TIMESTAMP.log"
SUMMARY_FILE="$LOG_DIR/summary_$DATE.txt"
ALERT_FILE="$LOG_DIR/alert_$TIMESTAMP.txt"
FP_LOG="$LOG_DIR/false-positive_$DATE.log"

HIGH_PRIORITY_RULES="Judol_PHPBackdoor|Judol_WebShell|Judol_Wordpress|Judol_BlackSEO_Htaccess"

mkdir -p "$LOG_DIR"

# ── Load whitelist patterns ───────────────────────────────────
load_whitelist() {
    WHITELIST_PATTERNS=()
    if [ -f "$WHITELIST" ]; then
        while IFS= read -r line; do
            [[ "$line" =~ ^#.*$ || -z "$line" ]] && continue
            WHITELIST_PATTERNS+=("$line")
        done < "$WHITELIST"
    fi
}

is_whitelisted() {
    local filepath="$1"
    for pattern in "${WHITELIST_PATTERNS[@]}"; do
        # shellcheck disable=SC2254
        if [[ "$filepath" == $pattern ]]; then
            return 0
        fi
    done
    return 1
}

filter_results() {
    local raw_output="$1"
    local -n _clean_ref=$2
    local -n _fp_ref=$3
    _clean_ref=""
    _fp_ref=0

    while IFS= read -r line; do
        [ -z "$line" ] && continue
        local filepath
        filepath=$(echo "$line" | awk '{print $2}')
        if is_whitelisted "$filepath"; then
            echo "[FP-SKIP] $line" >> "$FP_LOG"
            _fp_ref=$((_fp_ref + 1))
        else
            _clean_ref+="$line"$'\n'
        fi
    done <<< "$raw_output"
}

logf() {
    echo "$*" | tee -a "$LOG_FILE"
}

# ── Compile rules once for performance ───────────────────────
compile_rules() {
    logf "Compiling YARA rules..."
    if yarac "$RULES_DIR"/*.yar "$COMPILED_RULES" 2>/dev/null; then
        logf "[OK] Compiled: $COMPILED_RULES"
    else
        logf "[WARN] yarac failed, using uncompiled rules (slower)"
        COMPILED_RULES=""
    fi
}

# Run yara — uses compiled rules if available
run_yara() {
    local target="$1"
    if [ -n "$COMPILED_RULES" ]; then
        yara -r --compiled-rules "$COMPILED_RULES" "$target" 2>/dev/null
    else
        yara -r "$RULES_DIR"/*.yar "$target" 2>/dev/null
    fi
}

# Run yara via find (for dirs needing exclusions: node_modules, vendor, .next)
run_yara_filtered() {
    local target="$1"
    shift
    local extensions=("$@")

    local ext_args=()
    for ext in "${extensions[@]}"; do
        ext_args+=(-o -name "$ext")
    done
    # Remove leading -o
    unset 'ext_args[0]'

    local file_list
    file_list=$(find "$target" -type f \
        ! -path "*/node_modules/*" \
        ! -path "*/.next/*" \
        ! -path "*/vendor/*" \
        ! -path "*/.git/*" \
        ! -path "*/storage/logs/*" \
        \( "${ext_args[@]}" \) 2>/dev/null)

    [ -z "$file_list" ] && return

    if [ -n "$COMPILED_RULES" ]; then
        echo "$file_list" | xargs -d'\n' -r yara --compiled-rules "$COMPILED_RULES" 2>/dev/null
    else
        echo "$file_list" | xargs -d'\n' -r yara "$RULES_DIR"/*.yar 2>/dev/null
    fi
}

TOTAL_HITS=0
HIGH_HITS=0
SITES_INFECTED=()
TOTAL_SITES=0

# ── scan_dir: scan rekursif biasa ─────────────────────────────
scan_dir() {
    local site_name="$1"
    local site_path="$2"

    [ -d "$site_path" ] || return
    TOTAL_SITES=$((TOTAL_SITES + 1))

    logf ""
    logf "--- Scanning: $site_name ---"
    logf "    Path: $site_path"

    local raw_result
    raw_result=$(run_yara "$site_path")

    _process_result "$site_name" "$raw_result"
}

# ── scan_dir_ex: scan dengan exclusion (nextjs/express/laravel) ──
scan_dir_ex() {
    local site_name="$1"
    local site_path="$2"
    shift 2
    local extensions=("$@")

    [ -d "$site_path" ] || return
    TOTAL_SITES=$((TOTAL_SITES + 1))

    logf ""
    logf "--- Scanning: $site_name ---"
    logf "    Path: $site_path"

    local raw_result
    raw_result=$(run_yara_filtered "$site_path" "${extensions[@]}")

    _process_result "$site_name" "$raw_result"
}

_process_result() {
    local site_name="$1"
    local raw_result="$2"

    if [ -z "$raw_result" ]; then
        logf "    [OK] Bersih"
        return
    fi

    local result fp_count
    filter_results "$raw_result" result fp_count
    result=$(echo "$result" | sed '/^$/d')

    [ "$fp_count" -gt 0 ] && logf "    [FP] $fp_count hasil whitelist-skip → $FP_LOG"

    if [ -z "$result" ]; then
        logf "    [OK] Bersih (setelah whitelist filter)"
        return
    fi

    local hit_count
    hit_count=$(echo "$result" | wc -l)
    TOTAL_HITS=$((TOTAL_HITS + hit_count))

    logf "[!] DETEKSI ($hit_count hits):"
    echo "$result" | tee -a "$LOG_FILE"

    SITES_INFECTED+=("$site_name")

    if echo "$result" | grep -qE "$HIGH_PRIORITY_RULES"; then
        HIGH_HITS=$((HIGH_HITS + 1))
        echo "[!!] HIGH PRIORITY - $site_name" >> "$ALERT_FILE"
        echo "$result" | grep -E "$HIGH_PRIORITY_RULES" >> "$ALERT_FILE"
        echo "" >> "$ALERT_FILE"
    fi
}

# ─────────────────────────────────────────────────────────────
load_whitelist
compile_rules
logf "================================================================"
logf "YARA JUDOL SCAN v2 - $TIMESTAMP"
logf "Host     : $(hostname)"
logf "Rules    : $RULES_DIR"
logf "Whitelist: ${#WHITELIST_PATTERNS[@]} pattern(s) loaded"
logf "================================================================"

# ── WordPress sites ──────────────────────────────────────────
logf ""
logf "=== WORDPRESS SITES ==="
for site_path in "$WEB_BASE/wordpress"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == "DEPLOY-GUIDE.md" || "$site_name" == "deploy-wp.sh" || "$site_name" == ".claude" ]] && continue
    # WP with html/ subdir pattern
    if [ -d "${site_path}html" ]; then
        scan_dir "$site_name" "${site_path}html"
    else
        scan_dir "$site_name" "$site_path"
    fi
done

# ── CodeIgniter sites ────────────────────────────────────────
logf ""
logf "=== CODEIGNITER SITES ==="
for site_path in "$WEB_BASE/codeigniter"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    scan_dir "$site_name" "$site_path"
done

# ── Laravel sites ────────────────────────────────────────────
logf ""
logf "=== LARAVEL SITES ==="
for site_path in "$WEB_BASE/laravel"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == "backup" || "$site_name" == ".claude" ]] && continue
    # Scan full dir tapi skip vendor/node_modules/storage logs
    scan_dir_ex "$site_name" "$site_path" "*.php" "*.js" "*.blade.php" ".htaccess"
done

# ── PHP Native sites ─────────────────────────────────────────
logf ""
logf "=== PHP NATIVE SITES ==="
for site_path in "$WEB_BASE/php-native"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    scan_dir "$site_name" "$site_path"
done

# ── Static HTML sites ────────────────────────────────────────
logf ""
logf "=== STATIC HTML SITES ==="
for site_path in "$WEB_BASE/html_static"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    scan_dir "$site_name" "$site_path"
done

# ── Yii2 sites ───────────────────────────────────────────────
logf ""
logf "=== YII2 SITES ==="
for site_path in "$WEB_BASE/yii2"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    # Skip vendor (Yii2 dependencies)
    scan_dir_ex "$site_name" "$site_path" "*.php" "*.js" ".htaccess"
done

# ── Next.js sites ────────────────────────────────────────────
logf ""
logf "=== NEXT.JS SITES ==="
for site_path in "$WEB_BASE/nextjs"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    # Skip node_modules + .next build artifacts
    scan_dir_ex "$site_name" "$site_path" "*.js" "*.ts" "*.tsx" "*.jsx" "*.mjs"
done

# ── Express sites ────────────────────────────────────────────
logf ""
logf "=== EXPRESS SITES ==="
for site_path in "$WEB_BASE/express"/*/; do
    site_name=$(basename "$site_path")
    [[ "$site_name" == ".claude" ]] && continue
    # Skip node_modules
    scan_dir_ex "$site_name" "$site_path" "*.js" "*.ts" "*.mjs"
done

# ── SUMMARY ──────────────────────────────────────────────────
logf ""
logf "================================================================"
logf "RINGKASAN SCAN v2 - $TIMESTAMP"
logf "Total site   : $TOTAL_SITES"
logf "Total hits   : $TOTAL_HITS"
logf "HIGH priority: $HIGH_HITS site(s)"
if [ ${#SITES_INFECTED[@]} -gt 0 ]; then
    logf "Site terinfeksi:"
    for s in "${SITES_INFECTED[@]}"; do
        logf "  - $s"
    done
else
    logf "Semua site bersih."
fi
logf "Log lengkap  : $LOG_FILE"
[ -f "$FP_LOG" ] && logf "False positive: $FP_LOG"
logf "================================================================"

cat "$LOG_FILE" >> "$SUMMARY_FILE"

if [ -s "$ALERT_FILE" ]; then
    echo ""
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    echo "!!! HIGH PRIORITY ALERT - SEGERA INVESTIGASI !!!"
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    cat "$ALERT_FILE"
fi

exit 0
