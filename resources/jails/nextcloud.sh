#!/bin/sh
# Fresh Nextcloud worker, run as root in a prepared FreeBSD jail.
# /root/fledglet: private settings.json, package roots, helpers and templates,
# reviewed web fragments, optional theme background/TLS files and verified Push artifact.
# For prepare, also stage package-settings (root-owned mode 0600 or 0400):
# "<repository> <database> <version>" on one line from the reviewed selections.
# Secrets arrive only on stdin: database {db_password}; install {db_password,
# admin_password}; finish {connector,talk?} only when office or Talk is selected.
# Each phase runs once in order. Failed or interrupted phases require inspection.
set +x
set +v
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

fail() { printf '%s\n' "Nextcloud worker: $*" >&2; exit 1; }
[ "$#" -eq 1 ] || fail 'Usage: sh nextcloud.sh prepare|database|install|apps|branding|publish|finish'
mode=$1
case "$mode" in prepare|database|install|apps|branding|publish|finish) ;; *) fail 'Unknown phase.' ;; esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root inside the Nextcloud jail.'
[ "$(uname -s)" = FreeBSD ] || fail 'The selected FreeBSD target is required.'
[ "$(sysctl -n security.jail.jailed)" = 1 ] || fail 'Refusing to run outside a jail.'
command -v mdo >/dev/null 2>&1 || fail 'The FreeBSD base mdo utility is required.'

# Re-enter once with native hard and soft core limits, before reading secrets.
if [ "${_cloud_worker_limit_pid:-}" != "$$" ]; then
    exec /usr/bin/env _cloud_worker_limit_pid="$$" /usr/bin/limits -B -c 0 /bin/sh "$0" "$@"
fi
unset _cloud_worker_limit_pid

PAYLOAD=/root/fledglet
SETTINGS=$PAYLOAD/settings.json
TEMPLATES=$PAYLOAD/resources/templates/nextcloud
BOOTSTRAP=$PAYLOAD/resources/jails/nextcloud-bootstrap.php
CREATE_USER=$PAYLOAD/resources/jails/create-user.php
PG_HELPER=/usr/local/libexec/cloud-nextcloud-database.php
APP=/usr/local/www/nextcloud
STATE=/var/db/fledglet
HELPER=/usr/local/libexec/cloud-nextcloud-bootstrap.php
NGINX=/usr/local/etc/nginx/fledglet
stage=
cron_fenced=0
antivirus_active=0
push_active=0
control_uncertain=0
# Bound only rc controls, never the package/configuration worker. -f deliberately
# waits for the launcher, not its successful daemon descendants. It does NOT
# prove descendant cleanup: exit70 signals an uncertain service operation.
service() {
    [ "$#" -eq 2 ] || exit 70
    case "$1" in cron|clamav_freshclam|clamav_clamd|cloud_notify_push|mysql-server|postgresql|cloud_postgresql_dirs|redis|cloud_php_dirs|apache24|nginx|php_fpm) ;; *) exit 70 ;; esac
    case "$2" in
        status|onestatus) control_seconds=10 ;;
        start|onestart|graceful) control_seconds=60; [ "$1" != postgresql ] || control_seconds=75 ;;
        reload) [ "$1" = nginx ] || exit 70; control_seconds=60 ;;
        stop|onestop) case "$1" in mysql-server|postgresql) control_seconds=180 ;; *) control_seconds=90 ;; esac ;;
        oneinitdb) [ "$1" = postgresql ] || exit 70; control_seconds=180 ;;
        *) control_uncertain=1; exit 70 ;;
    esac
    control_result=0
    # Reserve 42 for a confirmed native stopped status. A dispatch or timeout
    # setup failure must not authorize starting a service or replacing its configuration.
    # shellcheck disable=SC2016
    /usr/bin/timeout -f -k 5s "${control_seconds}s" /bin/sh -c '
        case "$2" in
            status|onestatus) ;;
            *)
                /usr/sbin/service "$@" < /dev/null
                [ "$?" -eq 0 ] && exit 0
                exit 70 ;;
        esac
        case "$1" in
            postgresql)
                # rc.subr collapses pg_ctl status 3 (stopped) and other
                # failures to 1; observe the native status directly.
                /usr/bin/mdo -u postgres /usr/local/bin/pg_ctl -D /var/db/postgres/data status < /dev/null
                case "$?" in
                    0) exit 0 ;;
                    3) process=postgres ;;
                    *) exit 70 ;;
                esac ;;
            *)
                rc_name=$1
                case "$1" in
                    mysql-server) rc_name=mysql; process="mariadbd|mysqld" ;;
                    apache24) process=httpd ;;
                    php_fpm) process=php-fpm ;;
                    redis) process=redis-server ;;
                    clamav_clamd) process=clamd ;;
                    clamav_freshclam) process=freshclam ;;
                    cloud_notify_push) process=notify_push ;;
                    cron|nginx) process=$1 ;;
                    *) exit 70 ;;
                esac
                report=$(/usr/sbin/service "$@" < /dev/null 2>&1)
                native_status=$?
                printf "%s\n" "$report"
                case "$native_status:$report" in
                    0:*) exit 0 ;;
                    "1:$rc_name is not running.") ;;
                    *) exit 70 ;;
                esac ;;
        esac
        # rc.subr discards ps errors. A successful kernel process inventory
        # with no matching process is required before reporting stopped.
        /usr/bin/pgrep -x "$process" > /dev/null
        [ "$?" -eq 1 ] || exit 70
        if [ "$1" = cloud_notify_push ]; then
            # Its daemon(8) supervisor can be alive between child restarts.
            pidfile=/var/run/cloud-notify-push/supervisor.pid
            [ ! -e "$pidfile" ] && [ ! -L "$pidfile" ] || exit 70
        fi
        exit 42
    ' service-control "$@" < /dev/null \
        >> "$STATE/service-control.log" 2>&1 || control_result=$?
    case "$2:$control_result" in
        *:0) return 0 ;;
        status:42|onestatus:42) return 1 ;;
        *) control_uncertain=1; printf '%s\n' 'Service control failed or timed out; inspect the retained jail.' >&2; exit 70 ;;
    esac
}

restart_fpm() {
    # Explicit 150s nominal policy: stop90 + start60; observations separately10.
    # Do not start a replacement until both rc status and process closure agree.
    service php_fpm onestop
    if service php_fpm onestatus >/dev/null 2>&1; then
        control_uncertain=1; exit 70
    fi
    service php_fpm onestart
    service php_fpm onestatus >/dev/null 2>&1 || { control_uncertain=1; exit 70; }
    [ -S /var/run/php-fpm/nextcloud.sock ] || { control_uncertain=1; exit 70; }
    if [ "$office_backend" != none ]; then
        [ -S /var/run/php-fpm/office-callback.sock ] || { control_uncertain=1; exit 70; }
    fi
}

cleanup() {
    result=$?
    if [ "$result" -eq 0 ] || [ "$control_uncertain" = 1 ]; then
        # Successful phases already established their intended service state.
        # In particular, prepare leaves cron disabled and stopped by close_cron.
        # Never race another rc action after timeout/cancellation.
        [ -z "$stage" ] || rm -rf -- "$stage"
        return "$result"
    fi
    if [ "$cron_fenced" = 1 ]; then
        # Never reopen scheduling on failure/cancellation, including a partially
        # successful activation.
        sysrc cron_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        if service cron onestatus < /dev/null >/dev/null 2>&1; then
            service cron onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
        fi
    fi
    if [ "$antivirus_active" = 1 ]; then
        sysrc clamav_clamd_enable=NO clamav_freshclam_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        for scanner_service in clamav_freshclam clamav_clamd; do
            if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
                service "$scanner_service" onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
            fi
        done
    fi
    if [ "$push_active" = 1 ]; then
        sysrc cloud_notify_push_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 || :
        if service cloud_notify_push onestatus < /dev/null >/dev/null 2>&1; then
            service cloud_notify_push onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
        fi
    fi
    [ -z "$stage" ] || rm -rf -- "$stage"
    return "$result"
}
trap cleanup EXIT
trap 'control_uncertain=1; exit 70' HUP INT TERM

private_input() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail 'A required private-mode input is missing or is a symlink.'
    case "$(stat -f '%u:%Lp' "$1")" in 0:600|0:400) ;; *) fail 'Private-mode inputs must be root-owned mode 0600 or 0400.' ;; esac
}

private_file() {
    private_input "$1"
    [ "$(stat -f '%z' "$1")" -le "${2:-65536}" ] || fail 'Input exceeds the size limit.'
}

[ -d "$PAYLOAD" ] && [ ! -L "$PAYLOAD" ] || fail 'Missing payload directory.'
[ "$(stat -f '%u:%Lp' "$PAYLOAD")" = 0:700 ] || fail 'The payload directory must be root-owned mode 0700.'
private_file "$SETTINGS"
private_file "$BOOTSTRAP" 262144
if [ -e "$CREATE_USER" ] || [ -L "$CREATE_USER" ]; then
    private_file "$CREATE_USER"
fi
[ "$(uname -m)" = amd64 ] || fail 'Nextcloud installation requires an amd64 jail.'

# Ordinary helpers must not consume the host's secret pipe.
json() { /usr/local/bin/php -d display_errors=0 -d log_errors=0 "$BOOTSTRAP" "$@" < /dev/null; }

load_worker_settings() {
    worker_settings=$(json worker-settings) || fail 'Cannot validate Nextcloud settings.json.'
    read -r configured_repository configured_database nextcloud_release php_package office_backend <<EOF
$worker_settings
EOF
}

if [ "$mode" = prepare ]; then
    # Read the package selection before pkg supplies PHP.
    private_file "$PAYLOAD/package-settings" 64
    read -r repository database_engine database_version < "$PAYLOAD/package-settings" \
        || fail 'Cannot read Nextcloud package-settings.'
    case "$repository" in latest|quarterly) ;; *) fail 'Invalid Nextcloud package repository.' ;; esac
else
    load_worker_settings
    database_engine=$configured_database
fi

case "$database_engine" in
    mariadb) DB_DATA=/var/db/mysql; DB_LOG=/var/log/mysql ;;
    postgresql) DB_DATA=/var/db/postgres/data; DB_LOG=/var/log/postgresql ;;
    *) fail 'Unknown database engine.' ;;
esac
for directory in "$APP" /var/nc-data "$DB_DATA" "$DB_LOG" /var/log /var/nc-tmp; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail "Missing persistent directory: $directory"
done

occ() { mdo -u www /usr/local/bin/php "$APP/occ" --no-interaction "$@"; }
render() {
    template=$1
    if [ "$office_backend" = none ]; then
        case "$template" in https.conf|external.conf) template=${template%.conf}-none.conf ;; esac
    fi
    json render "$TEMPLATES/$template" > "$stage/$1"
}

select_web_server() {
    web_server=$(json web-server)
    case "$web_server" in
        apache) web_service=apache24 ;;
        nginx) web_service=nginx ;;
        *) fail 'Unknown web server.' ;;
    esac
}

install_harp_proxy() {
    harp_source="$PAYLOAD/$web_server-harp.conf"
    case "$web_server" in
        apache) harp_target=/usr/local/etc/apache24/cloud-harp.conf ;;
        nginx) harp_target="$NGINX/routes/harp.conf" ;;
    esac
    private_file "$harp_source"
    [ ! -e "$harp_target" ] && [ ! -L "$harp_target" ] || fail 'The HaRP proxy target already exists.'
    install -S -o root -g wheel -m 600 "$harp_source" "$harp_target"
}

prepare_nginx() {
    for directory in "$NGINX" "$NGINX/routes"; do
        if [ -e "$directory" ] || [ -L "$directory" ]; then
            [ -d "$directory" ] && [ ! -L "$directory" ] \
                && [ "$(stat -f '%u:%g:%Lp' "$directory")" = '0:0:755' ] \
                || fail 'Managed Nginx include directory ownership changed.'
        else
            install -d -o root -g wheel -m 755 "$directory"
        fi
    done
    install -d -o root -g wheel -m 750 /var/log/nginx
    install -d -o www -g www -m 700 /var/nc-tmp/nginx
    for log in /var/log/nginx/cloud-access.log /var/log/nginx/cloud-error.log; do
        [ -e "$log" ] || install -o root -g wheel -m 640 /dev/null "$log"
    done
    install -o root -g wheel -m 644 "$TEMPLATES/nginx-newsyslog.conf" \
        /usr/local/etc/newsyslog.conf.d/cloud-nextcloud-nginx.conf
    sed -i '' '\@^/var/log/httpd-@d' /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
    stage_nginx_candidate
    render nginx-app.conf
    render nginx-challenge.conf
    private_file "$PAYLOAD/nginx-office-closed.conf"
    cp "$stage/nginx-app.conf" "$nginx_candidate/app.conf"
    cp "$stage/nginx-challenge.conf" "$nginx_candidate/vhost.conf"
    cp "$PAYLOAD/nginx-office-closed.conf" "$nginx_candidate/routes.conf"
    : > "$nginx_candidate/servers.conf"
    test_nginx_candidate
    install -S -o root -g wheel -m 644 "$stage/nginx.conf" /usr/local/etc/nginx/nginx.conf
    install -S -o root -g wheel -m 644 "$nginx_candidate/app.conf" "$NGINX/app.conf"
    install -S -o root -g wheel -m 644 "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/routes.conf" "$NGINX/routes.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/servers.conf" "$NGINX/servers.conf"
}

stage_nginx_candidate() {
    # Relative managed includes resolve from nginx.conf, so the parser can
    # test the same layout in the private stage without editing live files.
    nginx_candidate="$stage/fledglet"
    mkdir "$nginx_candidate"
    render nginx.conf
}

test_nginx_candidate() {
    /usr/local/sbin/nginx -t -c "$stage/nginx.conf" < /dev/null
}

stage_nginx_application() {
    stage_nginx_candidate
    cmp -s "$stage/nginx.conf" /usr/local/etc/nginx/nginx.conf \
        || fail 'Managed Nginx main configuration changed before publication.'
    render nginx-app.conf
    cmp -s "$stage/nginx-app.conf" "$NGINX/app.conf" \
        || fail 'Managed Nginx application configuration changed before publication.'
    cp "$stage/nginx-app.conf" "$nginx_candidate/app.conf"
    if [ "$1" = external ]; then vhost=nginx-external.conf; else vhost=nginx-https.conf; fi
    render "$vhost"
    cp "$stage/$vhost" "$nginx_candidate/vhost.conf"
}

publish_nginx() {
    stage_nginx_application "$tls_mode"
    cp "$NGINX/routes.conf" "$NGINX/servers.conf" "$nginx_candidate/"
    test_nginx_candidate
    install -S -o root -g wheel -m 644 "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf"
}

finish_nginx_routes() {
    tls_mode=$(json get tls_mode)
    stage_nginx_application "$tls_mode"
    cmp -s "$nginx_candidate/vhost.conf" "$NGINX/vhost.conf" \
        || fail 'Managed Nginx application vhost changed before integration.'
    {
        cat "$PAYLOAD/$office_proxy"
        cat "$PAYLOAD/nginx-push.conf"
        if [ "$talk_selected" = yes ]; then
            private_file "$PAYLOAD/nginx-talk.conf"
            cat "$PAYLOAD/nginx-talk.conf"
        fi
        if [ "$harp_selected" = yes ]; then printf 'include %s/routes/harp.conf;\n' "$NGINX"; fi
    } > "$nginx_candidate/routes.conf"
    cp "$PAYLOAD/nginx-push-callback.conf" "$nginx_candidate/servers.conf"
    test_nginx_candidate
    install -S -o root -g wheel -m 600 "$nginx_candidate/routes.conf" "$NGINX/routes.conf"
    install -S -o root -g wheel -m 600 "$nginx_candidate/servers.conf" "$NGINX/servers.conf"
}

stage_apache_application() {
    render httpd.conf
    cmp -s "$stage/httpd.conf" /usr/local/etc/apache24/httpd.conf \
        || fail 'Managed Apache main configuration changed before publication.'
}

test_apache_candidate() {
    awk -v vhost="$1" '
        $0 == "Include /usr/local/etc/apache24/cloud-vhost.conf" { $0 = "Include " vhost; count++ }
        { print }
        END { if (count != 1) exit 1 }
    ' "$stage/httpd.conf" > "$stage/apache-test.conf" \
        || fail 'Cannot stage the managed Apache vhost include.'
    /usr/local/sbin/httpd -t -f "$stage/apache-test.conf" < /dev/null
}

finish_apache_routes() {
    {
        cat "$PAYLOAD/$office_proxy"
        cat "$PAYLOAD/apache-push.conf"
        if [ "$talk_selected" = yes ]; then
            private_file "$PAYLOAD/apache-talk.conf"
            cat "$PAYLOAD/apache-talk.conf"
        fi
        if [ "$harp_selected" = yes ]; then printf 'Include /usr/local/etc/apache24/cloud-harp.conf\n'; fi
    } > "$stage/apache-routes.conf"
    cp "$PAYLOAD/apache-push-callback.conf" "$stage/apache-servers.conf"
    tls_mode=$(json get tls_mode)
    if [ "$tls_mode" = external ]; then vhost=external.conf; else vhost=https.conf; fi
    render "$vhost"
    cmp -s "$stage/$vhost" /usr/local/etc/apache24/cloud-vhost.conf \
        || fail 'Managed Apache application vhost changed before integration.'
    sed -e "s|Include /usr/local/etc/apache24/cloud-routes.conf|Include $stage/apache-routes.conf|" \
        -e "s|Include /usr/local/etc/apache24/cloud-servers.conf|Include $stage/apache-servers.conf|" \
        "$stage/$vhost" > "$stage/apache-vhost.conf"
    stage_apache_application
    test_apache_candidate "$stage/apache-vhost.conf"
    install -S -o root -g wheel -m 600 "$stage/apache-routes.conf" /usr/local/etc/apache24/cloud-routes.conf
    install -S -o root -g wheel -m 600 "$stage/apache-servers.conf" /usr/local/etc/apache24/cloud-servers.conf
}

installed_check() {
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" installed-check 3< "$SETTINGS" < /dev/null >> "$STATE/nextcloud-install.log" 2>&1 \
        || fail "Nextcloud is not a complete matching instance; inspect $STATE/nextcloud-install.log (root-only)."
}

optional_app_state() {
    occ app:list --output=json < /dev/null > "$stage/apps.json" 2>> "$STATE/nextcloud-finish.log" \
        || fail 'Native app inventory failed; inspect the private finish log.'
    occ config:app:get "$1" installed_version --default-value= < /dev/null > "$stage/installed-version" 2>> "$STATE/nextcloud-finish.log" \
        || fail 'Native app installation status failed; inspect the private finish log.'
    json app-state "$1" "$stage/apps.json" "$stage/installed-version"
}

install_optional_apps() {
    for app_id in $selected_apps; do
        app_state=$(optional_app_state "$app_id") || fail "Uncertain native $app_id status; inspect the private finish log."
        case "$app_state" in
            enabled) ;;
            missing)
                [ "$app_id" != files_external ] || fail 'Bundled files_external code is missing.'
                occ app:install "$app_id" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                    || fail "Native $app_id installation failed; inspect the private finish log."
                ;;
            disabled|bundled)
                occ app:enable "$app_id" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                    || fail "Native $app_id enable failed; inspect the private finish log."
                ;;
            *) fail 'Invalid native app state.' ;;
        esac
        [ "$(optional_app_state "$app_id")" = enabled ] \
            || fail "Native $app_id did not report completed installation/enabling."
        if [ "$app_id" = snappymail ]; then
            mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
                "$HELPER" snappymail-configure 3< "$SETTINGS" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail 'SnappyMail public configuration failed; inspect the private finish log.'
        fi
        if [ "$app_id" = files_external ]; then
            occ config:app:set files_external allow_user_mounting --value=no --type=boolean < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail 'External storage administrator-only configuration failed; inspect the private finish log.'
            mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
                "$HELPER" external-storage-check 3< "$SETTINGS" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
                || fail 'External storage administrator-only configuration was not confirmed.'
        fi
    done
}

install_client_push() {
    private_file "$PAYLOAD/$web_server-push.conf"
    private_file "$PAYLOAD/$web_server-push-callback.conf"
    private_file "$PAYLOAD/push.rc"
    private_file "$PAYLOAD/push-log.conf"
    private_file "$PAYLOAD/push-native.json"
    private_file "$PAYLOAD/notify-push.bin" 67108864
    [ "$(optional_app_state notify_push)" = enabled ] || fail 'Client Push app installation is incomplete.'
    digest=$(json push-digest 4< "$PAYLOAD/push-native.json") || fail 'Cannot read verified Client Push metadata.'
    [ "$(sha256 -q "$PAYLOAD/notify-push.bin")" = "$digest" ] || fail 'Client Push binary checksum mismatch.'
    for target in /usr/local/etc/rc.d/cloud_notify_push /usr/local/libexec/fledglet/notify_push; do
        [ ! -e "$target" ] && [ ! -L "$target" ] || fail "Client Push target already exists: $target"
    done
    sysrc cloud_notify_push_enable=NO < /dev/null
    for directory in /usr/local/libexec/fledglet /var/log/cloud-notify-push; do
        permissions=700
        [ "$directory" != /usr/local/libexec/fledglet ] || permissions=755
        if [ -e "$directory" ] || [ -L "$directory" ]; then
            [ -d "$directory" ] && [ ! -L "$directory" ] \
                && [ "$(stat -f '%u:%g:%Lp' "$directory")" = "0:0:$permissions" ] \
                || fail 'Client Push private directory ownership changed.'
        else
            install -d -o root -g wheel -m "$permissions" "$directory"
        fi
    done
    install -o root -g wheel -m 555 "$PAYLOAD/notify-push.bin" /usr/local/libexec/fledglet/notify_push
    push_log=/var/log/cloud-notify-push/notify_push.log
    [ ! -e "$push_log" ] && [ ! -L "$push_log" ] || fail 'Client Push log already exists.'
    install -o root -g wheel -m 600 /dev/null "$push_log"
    install -o root -g wheel -m 555 "$PAYLOAD/push.rc" /usr/local/etc/rc.d/cloud_notify_push
    install -o root -g wheel -m 600 "$PAYLOAD/push-log.conf" /usr/local/etc/newsyslog.conf.d/cloud-client-push.conf
    newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-client-push.conf < /dev/null
}

check_client_push() {
    push_active=1
    # App setup and authenticated event delivery are installation actions.
    service cloud_notify_push onestart < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    attempt=0
    until service cloud_notify_push onestatus < /dev/null >/dev/null 2>&1 \
        && json push-listener >/dev/null 2>> "$STATE/nextcloud-finish.log"; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 30 ] || fail 'Client Push supervisor/listener did not start.'
        sleep 1
    done
    occ notify_push:setup "$(json push-endpoint)" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Client Push native callback/Redis setup failed; scheduling remains closed.'
    # Independent strict TLS hostname/chain + authenticated WS and event proof.
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" push-proof 3< "$SETTINGS" 4< "$PAYLOAD/push-native.json" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Client Push strict TLS/WebSocket/event proof failed; scheduling remains closed.'
}

configure_antivirus() {
    # Reviewed FreeBSD ports 2026-10-18: clamav_clamd / clamav_freshclam rc scripts,
    # clamav account, /usr/local/etc/{clamd,freshclam}.conf and /var/*/clamav.
    antivirus_active=1
    sysrc clamav_clamd_enable=NO clamav_freshclam_enable=NO < /dev/null
    for scanner_service in clamav_freshclam clamav_clamd; do
        if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
            service "$scanner_service" onestop < /dev/null
        fi
        if service "$scanner_service" onestatus < /dev/null >/dev/null 2>&1; then
            fail 'Antivirus service did not stop; scheduling remains closed.'
        fi
    done
    id clamav < /dev/null >/dev/null
    # clamd creates/chowns its socket AFTER dropping privileges. Keep its own
    # group rather than grant the scanner www's application/data permissions.
    pw groupmod clamav -m www < /dev/null
    install -d -o clamav -g clamav -m 750 /var/db/clamav /var/log/clamav
    install -d -o clamav -g clamav -m 750 /var/run/clamav
    cat > "$stage/clamd.conf" <<'EOF'
User clamav
DatabaseDirectory /var/db/clamav
PidFile /var/run/clamav/clamd.pid
LocalSocket /var/run/clamav/clamd.sock
LocalSocketGroup clamav
LocalSocketMode 660
FixStaleSocket yes
StreamMaxLength 100M
LogFile /var/log/clamav/clamd.log
LogFileMaxSize 10M
LogRotate yes
EOF
    cat > "$stage/freshclam.conf" <<'EOF'
DatabaseOwner clamav
DatabaseDirectory /var/db/clamav
DatabaseMirror database.clamav.net
DNSDatabaseInfo current.cvd.clamav.net
ScriptedUpdates yes
Checks 12
PidFile /var/run/clamav/freshclam.pid
NotifyClamd /usr/local/etc/clamd.conf
UpdateLogFile /var/log/clamav/freshclam.log
LogFileMaxSize 10M
LogRotate yes
EOF
    install -o root -g clamav -m 640 "$stage/clamd.conf" /usr/local/etc/clamd.conf
    install -o root -g clamav -m 640 "$stage/freshclam.conf" /usr/local/etc/freshclam.conf
    # Native freshclam uses HTTPS for database.clamav.net and DNS TXT metadata.
    # Its signed CVD/CDIFF protocol and TLS checks are not replaced with fetch.
    /usr/local/bin/freshclam --config-file=/usr/local/etc/freshclam.conf < /dev/null
    service clamav_clamd onestart < /dev/null
    attempt=0
    until [ -S /var/run/clamav/clamd.sock ] && service clamav_clamd onestatus < /dev/null >/dev/null 2>&1; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 120 ] || fail 'ClamAV socket did not become ready.'
        sleep 1
    done
    [ "$(stat -f '%Su:%Sg:%Lp' /var/run/clamav/clamd.sock)" = clamav:clamav:660 ] \
        || fail 'Unexpected ClamAV socket ownership or permissions.'
    service clamav_freshclam onestart < /dev/null
    service clamav_freshclam onestatus < /dev/null >/dev/null 2>&1
}

antivirus_app_config() {
    occ config:app:set files_antivirus av_mode --value=socket < /dev/null
    occ config:app:set files_antivirus av_socket --value=/var/run/clamav/clamd.sock < /dev/null
    occ config:app:set files_antivirus av_infected_action --value=only_log < /dev/null
    occ config:app:set files_antivirus av_stream_max_length --value=104857600 --type=integer < /dev/null
}
start_service() { service "$1" status < /dev/null >/dev/null 2>&1 || service "$1" start < /dev/null; }

close_cron() {
    cron_fenced=1
    sysrc cron_enable=NO < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    if service cron onestatus < /dev/null >/dev/null 2>&1; then
        service cron onestop < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
        if service cron onestatus < /dev/null >/dev/null 2>&1; then
            fail 'Cron daemon did not stop; scheduling remains disabled.'
        fi
    fi
}

www_crontab() {
    # FreeBSD crontab -l can create missing spool directories. Observe only
    # the selected account in the jail's existing native spool.
    spool=/var/cron/tabs
    [ -d "$spool" ] || return 1
    [ ! -L "$spool/www" ] || return 1
    if [ -e "$spool/www" ]; then
        [ -f "$spool/www" ] || return 1
    fi
    if LC_ALL=C crontab -u www -l < /dev/null > "$stage/www-crontab" 2> "$stage/crontab.err"; then
        [ ! -s "$stage/crontab.err" ] && cmp -s "$TEMPLATES/www-crontab" "$stage/www-crontab" || return 1
        printf '%s\n' present
    else
        [ "$?" -eq 1 ] && [ ! -s "$stage/www-crontab" ] && [ ! -e "$spool/www" ] && [ ! -L "$spool/www" ] \
            && printf '%s\n' 'crontab: no crontab for www' | cmp -s "$stage/crontab.err" - || return 1
        printf '%s\n' absent
    fi
}

require_empty_storage() {
    contents=$(find "$1" -mindepth 1 -maxdepth 1 ! -name .zfs -print) \
        || fail "Cannot inventory storage: $1"
    [ -z "$contents" ] || fail "$2"
}

nextcloud_pkg() {
    /usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/local/sbin/pkg -C /dev/null -R "$stage/repo" "$@" </dev/null
}

install_packages() {
    private_file "$PAYLOAD/nextcloud-packages.txt" 16384
    set --
    while IFS= read -r name || [ -n "$name" ]; do
        # A package name or origin; never an option, URI or glob.
        case "$name" in
            ''|[!A-Za-z0-9]*|*[!A-Za-z0-9/_.+-]*|*/*/*|*/[!A-Za-z0-9]*|*/)
                fail 'Invalid package request.' ;;
        esac
        set -- "$@" "$name"
    done < "$PAYLOAD/nextcloud-packages.txt"
    [ "$#" -gt 0 ] || fail 'No Nextcloud package roots were selected.'
    private_file "$PAYLOAD/scripts/pkg-signed-refresh.sh"
    # shellcheck source=scripts/pkg-signed-refresh.sh
    . "$PAYLOAD/scripts/pkg-signed-refresh.sh"
    # Apply the selected branch only to these operations. The isolated directory
    # contains exactly one repository; later site files cannot override it.
    mkdir "$stage/repo" || return 1
    cat > "$stage/repo/ports.conf" <<EOF || return 1
FreeBSD-ports: {
  url: "pkg+https://pkg.FreeBSD.org/\${ABI}/${repository}",
  mirror_type: "srv",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
EOF
    umask 022
    if [ ! -e /usr/local/sbin/pkg ] && [ ! -L /usr/local/sbin/pkg ]; then
        # The base shim takes REPOS_DIR from the environment, not pkg's -R flag.
        # An inaccessible directory can select its fallback PACKAGESITE. Make
        # that fallback unusable: a device cannot contain the bootstrap package.
        /usr/bin/env -i PATH="$PATH" REPOS_DIR="$stage/repo" PACKAGESITE="file:///dev/null/\${ABI}" \
            /usr/sbin/pkg bootstrap -y -r FreeBSD-ports < /dev/null || return 1
    fi
    pkg_signed_refresh FreeBSD-ports nextcloud_pkg || return 1
    # Keep native refresh enabled: pkg can upgrade and re-exec itself. The
    # replacement may need to rebuild the just-verified catalogue schema
    # from the same isolated signed repository before installing the roots.
    nextcloud_pkg install -y -r FreeBSD-ports "$@" || return 1
    if [ "$database_engine" = mariadb ]; then
        # A port name strips the dot (for example 10.11 -> mariadb1011).
        # Verify the installed version before any database is initialized.
        mariadb_package=mariadb$(printf '%s' "$database_version" | tr -d .)-server
        installed=$(nextcloud_pkg query '%v' "$mariadb_package") \
            || fail "Could not verify the installed $mariadb_package version."
        case "${installed%%[_,]*}" in
            "$database_version"|"$database_version".*) ;;
            *) fail "Selected MariaDB $database_version, but $mariadb_package is $installed." ;;
        esac
    fi
}

start_mariadb() {
    require_empty_storage "$DB_DATA" 'Existing MariaDB data; refusing to initialize it.'
    sysrc mysql_enable=NO
    if ! service mysql-server onestatus >/dev/null 2>&1; then
        service mysql-server onestart >> "$STATE/database-init.log" 2>&1 \
            || fail "MariaDB initialization/start failed; inspect $STATE/database-init.log (root-only)."
    fi
    attempt=0
    until ready=$(mariadb --no-defaults --protocol=socket --socket=/var/run/mysql/mysql.sock \
            --connect-timeout=5 -u root --batch --skip-column-names \
            -e 'SELECT 1 FROM mysql.global_priv LIMIT 1' < /dev/null 2>> "$STATE/database-init.log") \
        && [ "$ready" = 1 ]; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 60 ] || fail "MariaDB did not become ready; inspect $STATE/database-init.log (root-only) and /var/log/mysql."
        sleep 1
    done
    [ -d "$DB_DATA/mysql" ] && [ ! -L "$DB_DATA/mysql" ] \
        || fail 'Initialized MariaDB system directory is missing or unsafe.'
    install -d -o root -g wheel -m 755 /etc/rc.conf.d
    # mysql-server loads rc.conf.d/mysql. rc.subr checks required_dirs
    # before the port precmd on subsequent starts, including jail boot.
    sysrc -f /etc/rc.conf.d/mysql required_dirs="$DB_DATA/mysql"
    sysrc mysql_enable=YES
}

prepare_postgresql() {
    chown postgres:postgres "$DB_DATA" "$DB_LOG"
    chmod 700 "$DB_DATA" "$DB_LOG"
    install -o root -g postgres -m 640 "$BOOTSTRAP" "$PG_HELPER"
    cat > "$stage/cloud_postgresql_dirs" <<'RC'
#!/bin/sh
# PROVIDE: cloud_postgresql_dirs
# REQUIRE: cleanvar
# BEFORE: postgresql
. /etc/rc.subr
name=cloud_postgresql_dirs
rcvar=cloud_postgresql_dirs_enable
start_cmd=cloud_postgresql_dirs_start
stop_cmd=:
cloud_postgresql_dirs_start()
{
    [ ! -L /var/run/postgresql ] || return 1
    install -d -o postgres -g postgres -m 700 /var/run/postgresql
}
load_rc_config "$name"
: "${cloud_postgresql_dirs_enable:=NO}"
run_rc_command "$1"
RC
    install -o root -g wheel -m 555 "$stage/cloud_postgresql_dirs" /usr/local/etc/rc.d/cloud_postgresql_dirs
    sysrc postgresql_enable=NO
    sysrc cloud_postgresql_dirs_enable=YES postgresql_data="$DB_DATA" \
        postgresql_initdb_flags='--encoding=UTF8 --locale=C --auth-local=peer --auth-host=scram-sha-256'
    service cloud_postgresql_dirs start

    require_empty_storage "$DB_DATA" 'Existing PostgreSQL data; refusing to initialize it.'
    service postgresql oneinitdb >> "$STATE/database-init.log" 2>&1
    [ -s "$DB_DATA/PG_VERSION" ] && [ -f "$DB_DATA/PG_VERSION" ] && [ ! -L "$DB_DATA/PG_VERSION" ] \
        || fail 'Initialized PostgreSQL cluster is missing its version file.'
    # rc cannot start this cluster before its private settings are in place.
    db_buffer=$(json db-buffer) || fail 'Cannot render PostgreSQL shared buffers.'
    db_connections=$(json db-connections) || fail 'Cannot render PostgreSQL connection limit.'
    case "$db_buffer" in ''|0*|*[!0-9]*) fail 'Invalid PostgreSQL shared buffers.' ;; esac
    case "$db_connections" in ''|0*|*[!0-9]*) fail 'Invalid PostgreSQL connection limit.' ;; esac
    cat > "$stage/pg_hba.conf" <<'HBA'
local   all         postgres                              peer
host    nextcloud   nextcloud   127.0.0.1/32              scram-sha-256
HBA
    cat > "$stage/postgresql.auto.conf" <<EOF
listen_addresses = '127.0.0.1'
port = 5432
unix_socket_directories = '/var/run/postgresql'
unix_socket_permissions = 0700
password_encryption = 'scram-sha-256'
shared_buffers = '${db_buffer}MB'
max_connections = $db_connections
fsync = on
synchronous_commit = on
full_page_writes = on
log_destination = 'stderr'
logging_collector = on
log_directory = '$DB_LOG'
log_filename = 'postgresql-%a.log'
log_file_mode = 0600
log_rotation_age = '1d'
log_rotation_size = 0
log_truncate_on_rotation = on
log_statement = 'none'
log_min_error_statement = 'panic'
EOF
    install -o postgres -g postgres -m 600 "$stage/pg_hba.conf" "$DB_DATA/pg_hba.conf"
    install -o postgres -g postgres -m 600 "$stage/postgresql.auto.conf" "$DB_DATA/postgresql.auto.conf"
    sysrc postgresql_enable=YES
}

start_postgresql() {
    start_service postgresql >> "$STATE/database-init.log" 2>&1 \
        || fail "PostgreSQL start failed; inspect $STATE/database-init.log (root-only)."
    ready=$(mdo -u postgres /usr/local/bin/psql -XAtw \
        -d 'host=/var/run/postgresql dbname=postgres user=postgres connect_timeout=5' \
        -c 'SELECT 1' < /dev/null 2>> "$STATE/database-init.log") \
        || fail "PostgreSQL private readiness query failed; inspect $STATE/database-init.log (root-only)."
    [ "$ready" = 1 ] \
        || fail 'PostgreSQL is not ready on its private peer-authenticated socket.'
}

start_database_cache() {
    if [ "$database_engine" = postgresql ]; then start_postgresql; else start_mariadb; fi
    start_service redis
    attempt=0
    until [ "$(redis-cli -s /var/run/redis/private/nextcloud.sock ping < /dev/null 2>/dev/null || true)" = PONG ]; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 30 ] || fail 'Redis did not become ready; inspect /var/log/redis.'
        sleep 1
    done
}

prepare() {
    for directory in "$APP" /var/nc-data "$DB_DATA" "$DB_LOG" /var/nc-tmp; do
        require_empty_storage "$directory" "Existing data; refusing to initialize: $directory"
    done
    if [ "$database_engine" = mariadb ]; then
        [ ! -e /root/.my.cnf ] && [ ! -L /root/.my.cnf ] || fail 'Unexpected root database client configuration.'
    fi
    # Base-jail rc may have started cron. Keep scheduling off until finish.
    close_cron
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    (install_packages) >> "$STATE/nextcloud-packages.log" 2>&1 \
        || fail "Signed Nextcloud package installation failed; inspect $STATE/nextcloud-packages.log (root-only)."
    load_worker_settings
    [ "$configured_repository" = "$repository" ] && [ "$configured_database" = "$database_engine" ] \
        || fail 'Nextcloud settings.json disagrees with the pre-package repository or database choice.'
    select_web_server
    sysrc "${web_service}_enable=NO" sendmail_enable=NONE
    # A prior jail start may have loaded packaged Apache settings. Close that
    # listener before replacing the config; status alone doesn't prove what it loaded.
    if [ "$web_server" = apache ] && service apache24 onestatus; then
        service apache24 onestop
        if service apache24 onestatus; then fail 'Apache did not stop before configuration.'; fi
    fi
    install -d -o root -g wheel -m 755 /usr/local/libexec /usr/local/etc/php-fpm.d
    install -o root -g www -m 640 "$BOOTSTRAP" "$HELPER"
    if [ -f "$CREATE_USER" ]; then
        install -o root -g www -m 640 "$CREATE_USER" /usr/local/libexec/cloud-nextcloud-create-user.php
    fi
    install -d -o www -g www -m 750 /var/log/nextcloud
    install -d -o root -g www -m 750 /var/log/php-fpm
    install -d -o redis -g redis -m 750 /var/log/redis /var/db/redis
    if [ "$database_engine" = mariadb ]; then
        install -d -o root -g wheel -m 755 /usr/local/etc/mysql/conf.d
        chown mysql:mysql "$DB_DATA" "$DB_LOG"
        chmod 750 "$DB_DATA" "$DB_LOG"
    fi
    chown www:www /var/nc-data
    chmod 750 /var/nc-data
    chown root:www /var/nc-tmp
    chmod 750 /var/nc-tmp
    install -d -o www -g www -m 700 /var/nc-tmp/uploads /var/nc-tmp/php-sessions /var/nc-tmp/nextcloud
    pw groupmod redis -m www
    for log in /var/log/php-fpm/php-error.log /var/log/nextcloud/cron.log; do
        [ -e "$log" ] || install -o www -g www -m 640 /dev/null "$log"
    done
    install -d -o root -g wheel -m 755 /usr/local/etc/newsyslog.conf.d /usr/local/etc/rc.d
    install -o root -g wheel -m 644 "$TEMPLATES/newsyslog.conf" /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
    install -o root -g wheel -m 555 "$TEMPLATES/cloud_php_dirs" /usr/local/etc/rc.d/cloud_php_dirs
    sysrc cloud_php_dirs_enable=YES php_fpm_enable=NO php_fpm_umask=0027 redis_enable=YES
    service cloud_php_dirs start < /dev/null

    # Discover the installed package's php.ini-production and compiled config paths;
    # never fall back to an empty php.ini or copy development defaults.
    php_paths=$(pkg query '%Fp' "$php_package") || fail 'Cannot list installed PHP configuration files.'
    php_base=$(printf '%s\n' "$php_paths" | awk '/\/php\.ini-production$/ { print }')
    php_ini_path=$(/usr/local/bin/php-config --ini-path)
    php_ini=$php_ini_path/php.ini
    php_scan=$(/usr/local/bin/php-config --ini-dir)
    [ -f "$php_base" ] && [ ! -L "$php_base" ] || fail 'PHP package production defaults were not found.'
    case "$php_ini" in /*/*) ;; *) fail 'PHP did not report an absolute php.ini path.' ;; esac
    case "$php_scan" in /*) ;; *) fail 'PHP did not report an absolute extension settings path.' ;; esac
    install -d -o root -g wheel -m 755 "$php_scan"
    [ -e "$php_ini" ] || install -o root -g wheel -m 644 "$php_base" "$php_ini"
    if [ "$web_server" = nginx ]; then
        for template in php.ini redis.conf; do render "$template"; done
    else
        for template in php.ini redis.conf httpd.conf challenge.conf; do render "$template"; done
    fi
    for config in php-fpm.conf www.conf; do
        case "$config" in php-fpm.conf) base=/usr/local/etc/php-fpm.conf.default ;; www.conf) base=/usr/local/etc/php-fpm.d/www.conf.default ;; esac
        [ -f "$base" ] || fail 'Missing packaged PHP-FPM production defaults.'
        template=$config
        if [ "$office_backend" = none ] && [ "$config" = www.conf ]; then template=www-none.conf; fi
        json patch-ini "$TEMPLATES/$template" "$base" > "$stage/$config"
    done
    install -m 644 "$stage/php.ini" "$php_scan/zz-cloud-nextcloud.ini"
    install -m 644 "$stage/php-fpm.conf" /usr/local/etc/php-fpm.conf
    install -m 644 "$stage/www.conf" /usr/local/etc/php-fpm.d/www.conf
    install -m 640 -o root -g redis "$stage/redis.conf" /usr/local/etc/redis.conf
    install -d -m 755 /usr/local/www/cloud-acme /usr/local/www/cloud-acme/empty \
        /usr/local/www/cloud-acme/.well-known /usr/local/www/cloud-acme/.well-known/acme-challenge
    if [ "$web_server" = nginx ]; then
        prepare_nginx
    else
        test_apache_candidate "$stage/challenge.conf"
        private_file "$PAYLOAD/apache-office-closed.conf"
        install -S -o root -g wheel -m 600 "$PAYLOAD/apache-office-closed.conf" \
            /usr/local/etc/apache24/cloud-routes.conf
        install -S -o root -g wheel -m 600 /dev/null /usr/local/etc/apache24/cloud-servers.conf
        install -S -m 644 "$stage/challenge.conf" /usr/local/etc/apache24/cloud-vhost.conf
        install -S -m 644 "$stage/httpd.conf" /usr/local/etc/apache24/httpd.conf
    fi
    php-fpm -t < /dev/null

    edition=$(json server-edition)
    if [ "$edition" = enterprise ]; then
        archive_file="$PAYLOAD/nextcloud-enterprise.tar"
        digest_file="$PAYLOAD/nextcloud-enterprise.sha256"
        private_input "$archive_file"
        private_file "$digest_file" 65
        digest=$(cat "$digest_file")
        case "$digest" in *[!0-9a-f]*) fail 'Invalid trusted Nextcloud Enterprise archive digest.' ;; esac
        [ "${#digest}" -eq 64 ] && [ "$(sha256 -q "$archive_file")" = "$digest" ] \
            || fail 'Nextcloud Enterprise archive does not match the trusted vendor SHA-256.'
    else
        archive="nextcloud-${nextcloud_release}.tar.bz2"
        archive_file="$stage/$archive"
        fetch -o "$archive_file" "https://download.nextcloud.com/server/releases/$archive" < /dev/null
        fetch -o "$stage/$archive.asc" "https://download.nextcloud.com/server/releases/$archive.asc" < /dev/null
        release_key=28806A878AE423A28372792ED75899B9A724937A
        mkdir -m 700 "$stage/gnupg"
        if fetch -T 20 -o "$stage/nextcloud.asc" https://nextcloud.com/nextcloud.asc < /dev/null; then
            gpg --homedir "$stage/gnupg" --batch --no-tty --import "$stage/nextcloud.asc" \
                < /dev/null >/dev/null 2>&1 || fail 'Nextcloud release key import failed.'
        else
            printf '%s\n' 'Nextcloud release key download failed; trying keyserver.ubuntu.com over HTTPS.'
            # The private jail has IPv4 egress only. Use the FreeBSD CA bundle
            # for dirmngr TLS validation without changing global GPG settings.
            printf '%s\n' 'disable-ipv6' 'hkp-cacert /etc/ssl/cert.pem' > "$stage/gnupg/dirmngr.conf"
            gpg --homedir "$stage/gnupg" --batch --no-tty --keyserver hkps://keyserver.ubuntu.com \
                --recv-keys "$release_key" < /dev/null >/dev/null 2> "$stage/keyserver.log" \
                || fail 'Nextcloud release key could not be retrieved from keyserver.ubuntu.com.'
        fi
        gpg --homedir "$stage/gnupg" --batch --no-tty --status-fd 1 --verify "$stage/$archive.asc" "$archive_file" \
            < /dev/null > "$stage/signature.status" 2> "$stage/signature.log" || fail 'Nextcloud archive signature verification failed.'
        # VALIDSIG's final field identifies the primary key when a subkey signed.
        awk -v key="$release_key" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == key || $12 == key) { valid=1 } END { exit !valid }' \
            "$stage/signature.status" || fail 'Archive was not signed by the pinned Nextcloud release key.'
    fi
    require_empty_storage "$APP" 'Application files appeared before extraction.'
    require_empty_storage /var/nc-data 'Data appeared before code preparation.'
    tar -xf "$archive_file" --strip-components 1 --no-same-owner --no-same-permissions -C "$APP"
    json code-check
    if [ "$edition" = enterprise ]; then
        rm -- "$archive_file" "$digest_file"
    fi
    chown -R www:www "$APP"
    chmod 750 "$APP/config"
    install -d -o www -g www -m 750 "$APP/custom_apps"
    if [ "$database_engine" = postgresql ]; then
        sed -i '' '\@^/var/log/mysql/@d' /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf
        prepare_postgresql
    else
        # Retain the package my.cnf/server.cnf and load our last-sorted overrides.
        render my.cnf
        install -m 644 "$stage/my.cnf" /usr/local/etc/mysql/conf.d/zz-cloud-nextcloud.cnf
        # A vendor option-file change must not expose the database listener.
        sysrc mysql_args='--bind-address=127.0.0.1 --socket=/var/run/mysql/mysql.sock'
        install -o root -g wheel -m 555 "$TEMPLATES/mysql-flush-logs" /usr/local/libexec/cloud-mysql-flush-logs
    fi
    start_database_cache
    # Only challenge HTTP is reachable. No FPM service or uninstalled app vhost.
    if [ "$web_server" = nginx ]; then
        sysrc nginx_enable=YES
        start_service nginx
    else
        service apache24 onestart
        service apache24 onestatus || fail 'Apache did not start with the checked challenge configuration.'
    fi
    newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-nextcloud.conf < /dev/null
    if [ "$web_server" = nginx ]; then
        newsyslog -n -f /usr/local/etc/newsyslog.conf.d/cloud-nextcloud-nginx.conf < /dev/null
    else
        sysrc apache24_enable=YES
    fi
    printf '%s\n' 'Nextcloud prepare complete.'
}

database() {
    if [ "$database_engine" = postgresql ]; then
        set -- mdo -u postgres
        db_helper=$PG_HELPER
    else
        set --
        db_helper=$BOOTSTRAP
    fi
    "$@" /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$db_helper" database 3< "$SETTINGS" >> "$STATE/database-init.log" 2>&1 \
        || fail "Database phase failed; inspect $STATE/database-init.log (root-only)."
    printf '%s\n' 'Nextcloud database complete.'
}

install_nextcloud() {
    # Root retains stdin from the host and opens ONLY the public runtime on fd3.
    # FreeBSD mdo preserves both descriptors when switching to www.
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" install 3< "$SETTINGS" >> "$STATE/nextcloud-install.log" 2>&1 \
        || fail "Nextcloud installation failed; inspect $STATE/nextcloud-install.log (root-only) and the retained jail. Initialization cannot be resumed."
    chmod 600 "$APP/config/config.php"
    mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
        "$HELPER" mimetype-repair 3< "$SETTINGS" < /dev/null >> "$STATE/nextcloud-install.log" 2>&1 \
        || fail "Nextcloud mimetype repair failed; inspect $STATE/nextcloud-install.log (root-only). Publication remains blocked."
    printf '%s\n' 'Nextcloud install complete.'
}

publish() {
    select_web_server
    installed_check
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    tls_mode=$(json get tls_mode)
    hostname=$(json get public_hostname)
    json system-config > "$stage/system.json"
    occ config:import < "$stage/system.json" >> "$STATE/nextcloud-publish.log" 2>&1
    if [ "$web_server" != nginx ]; then
        occ maintenance:update:htaccess < /dev/null >> "$STATE/nextcloud-publish.log" 2>&1
    fi
    if [ -s "$PAYLOAD/tls/ca.pem" ]; then
        private_file "$PAYLOAD/tls/ca.pem" 1048576
        # certctl/package bootstrap may leave the public certificate parent 0700;
        # occ runs as www and must be able to traverse both public directories.
        install -d -m 755 /usr/local/share/certs /usr/local/share/certs/fledglet
        install -m 644 "$PAYLOAD/tls/ca.pem" /usr/local/share/certs/fledglet/ca.pem
        # FreeBSD 15.1 certctl creates public trust files subject to umask.
        # Keep them readable to www without relaxing this worker's private mask.
        (umask 022; certctl rehash < /dev/null)
        occ security:certificates:import /usr/local/share/certs/fledglet/ca.pem < /dev/null >> "$STATE/nextcloud-publish.log" 2>&1
    fi
    # Install and OCC have made their final core-code writes. Before any
    # application listener can open, leave only config and custom_apps writable.
    find "$APP" \( -path "$APP/config" -o -path "$APP/custom_apps" \) -prune -o \
        -exec chown -h root:www {} +
    find "$APP" \( -path "$APP/config" -o -path "$APP/custom_apps" \) -prune -o \
        \( -type d -o -type f \) -exec chmod u=rwX,g=rX,o= {} +
    chmod 750 "$APP/config" "$APP/custom_apps"
    chmod 600 "$APP/config/config.php"
    php-fpm -t < /dev/null
    sysrc php_fpm_enable=YES
    start_service php_fpm
    case "$tls_mode" in
        acme)
            start_service "$web_service"
            acme_email=$(json get acme_email)
            certbot certonly --webroot --webroot-path /usr/local/www/cloud-acme \
                --preferred-challenges http --non-interactive --agree-tos --keep-until-expiring \
                --config-dir /usr/local/etc/letsencrypt --work-dir /var/db/letsencrypt \
                --logs-dir /var/log/letsencrypt --cert-name "$hostname" --email "$acme_email" -d "$hostname" < /dev/null
            certbot_hook=certbot-deploy
            [ "$web_server" != nginx ] || certbot_hook=nginx-certbot-deploy
            install -m 555 "$TEMPLATES/$certbot_hook" /usr/local/libexec/cloud-certbot-deploy
            ;;
        provided)
            private_file "$PAYLOAD/tls/privkey.pem" 1048576
            private_file "$PAYLOAD/tls/fullchain.pem" 1048576
            install -d -m 700 /usr/local/etc/cloud-tls
            install -m 600 "$PAYLOAD/tls/fullchain.pem" /usr/local/etc/cloud-tls/fullchain.pem
            install -m 600 "$PAYLOAD/tls/privkey.pem" /usr/local/etc/cloud-tls/privkey.pem
            ;;
        external)
            # TLS exists only at the external proxy. It must preserve Host,
            # X-Forwarded-Proto: https and the WebSocket Upgrade/Connection headers.
            ;;
    esac
    if [ "$web_server" = nginx ]; then
        publish_nginx
        start_service nginx
        service nginx reload < /dev/null
    else
        if [ "$tls_mode" = external ]; then vhost=external.conf; else vhost=https.conf; fi
        render "$vhost"
        stage_apache_application
        test_apache_candidate "$stage/$vhost"
        install -S -m 644 "$stage/$vhost" /usr/local/etc/apache24/cloud-vhost.conf
        start_service apache24
        service apache24 graceful < /dev/null
    fi
    printf '%s\n' 'Nextcloud publish complete.'
}

branding() {
    [ ! -e "$STATE/publish" ] || fail 'The installer theme is fresh-install-only.'
    installed_check
    private_file "$PAYLOAD/branding/background.jpg" 10485760
    stage=$(mktemp -d /tmp/fledglet-branding.XXXXXX)
    chmod 755 "$stage"
    install -o root -g wheel -m 644 "$PAYLOAD/branding/background.jpg" "$stage/background.jpg"
    occ theming:config background "$stage/background.jpg"
    occ theming:config primary_color '#BAD660'
    occ theming:config background_color '#182622'
    # Native Theming now owns the image.
    rm "$stage/background.jpg"
    rmdir "$stage"
}

apps() {
    installed_check
    selected_apps=$(json apps)
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    install_optional_apps
    printf '%s\n' 'Native Nextcloud app installation complete.'
}

finish() {
    close_cron
    select_web_server
    selected_apps=$(json apps)
    tls_mode=$(json get tls_mode)
    stage=$(mktemp -d "$PAYLOAD/.nextcloud-work.XXXXXX")
    [ "$(www_crontab)" = absent ] || fail 'Cannot confirm an empty www crontab; no schedule was changed.'
    if printf '%s\n' "$selected_apps" | grep -Fxq files_antivirus; then
        # Do not put this function in an || condition: POSIX sh would suppress
        # errexit inside it and could continue after a signature/service error.
        configure_antivirus >> "$STATE/nextcloud-finish.log" 2>&1
    else
        [ "$?" -eq 1 ] || fail 'Cannot inspect selected Nextcloud apps.'
    fi
    case "$web_server:$office_backend" in
        nginx:none) office_proxy=nginx-office-closed.conf ;;
        nginx:*) office_proxy=nginx-office.conf ;;
        apache:none) office_proxy=apache-office-closed.conf ;;
        apache:*) office_proxy=apache-office.conf ;;
    esac
    private_file "$PAYLOAD/$office_proxy"
    install_client_push >> "$STATE/nextcloud-finish.log" 2>&1
    talk_selected=$(json native-talk)
    if [ "$office_backend" != none ] || [ "$talk_selected" = yes ]; then
        mdo -u www /usr/local/bin/php -d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 \
            "$HELPER" integration-import 3< "$SETTINGS" >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail 'Nextcloud integration failed; inspect the private finish log.'
    fi
    if [ "$antivirus_active" = 1 ]; then
        antivirus_app_config >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    # NC35 dispatches enabled apps' index requirements and skips existing indices.
    # Run after app setup while scheduling is still disabled.
    occ db:add-missing-indices < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Nextcloud missing-index maintenance failed; scheduling remains closed. Inspect the private finish log.'
    # CLI app/config changes do not invalidate the running FPM master's APCu
    # application/route caches. Without a restart, newly enabled callbacks can
    # still return404 even though occ sees the app. Clear both pools before the
    # real conversion/callback check; never work around it by accepting failure.
    restart_fpm < /dev/null
    harp_selected=$(json harp-selected)
    if [ "$harp_selected" = yes ]; then install_harp_proxy; fi
    if [ "$web_server" = nginx ]; then
        finish_nginx_routes
        service nginx reload < /dev/null
    else
        finish_apache_routes
        service apache24 graceful < /dev/null
    fi
    if [ "$harp_selected" = yes ]; then json harp-frontend-check; fi
    if [ "$office_backend" = onlyoffice ]; then
        occ onlyoffice:documentserver --check < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "ONLYOFFICE connection check failed; inspect $STATE/nextcloud-finish.log (root-only)."
    elif [ "$office_backend" = eurooffice ]; then
        occ eurooffice:documentserver --check < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "Euro-Office connection check failed; inspect $STATE/nextcloud-finish.log (root-only)."
    elif [ "$office_backend" = collabora ]; then
        code_internal="http://$(json get onlyoffice_ip):8081/collabora/"
        code_callback=$(json wopi-callback)
        # Explicit install action. Never call activation from Verify: it writes
        # discovery-derived configuration and can reset callback autodetection.
        occ richdocuments:activate-config --wopi-url "$code_internal" --callback-url "$code_callback" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
            || fail "Collabora activation failed; inspect $STATE/nextcloud-finish.log (root-only)."
        code_public=$(json get public_url)
        [ "$(occ config:app:get richdocuments wopi_url < /dev/null)" = "$code_internal" ] \
            && [ "$(occ config:app:get richdocuments wopi_callback_url < /dev/null)" = "$code_callback" ] \
            && [ "$(occ config:app:get richdocuments public_wopi_url < /dev/null)" = "${code_public%/}" ] \
            && [ "$(occ config:app:get richdocuments wopi_allowlist < /dev/null)" = "$(json get onlyoffice_ip)/32" ] \
            || fail "Collabora discovery/configuration postcondition differs; scheduling remains closed."
    fi
    occ background:cron < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    mdo -u www /usr/local/bin/php -f "$APP/cron.php" < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1 \
        || fail 'Initial background run failed; inspect the private finish log.'
    installed_check
    check_client_push
    if [ "$tls_mode" = acme ]; then
        renewal=/etc/cron.d/cloud-certbot
        [ ! -L /etc/cron.d ] || fail 'The certificate renewal directory is a symbolic link.'
        [ ! -e "$renewal" ] && [ ! -L "$renewal" ] || fail 'Unexpected certificate renewal schedule.'
    fi
    [ "$(www_crontab)" = absent ] || fail 'The www crontab is no longer empty; no schedule was changed.'
    crontab -u www "$TEMPLATES/www-crontab" < /dev/null
    [ "$(www_crontab)" = present ] || fail 'Installed www crontab did not match the source template.'
    if [ "$tls_mode" = acme ]; then
        [ -d /etc/cron.d ] || install -d -m 755 /etc/cron.d
        install -S -m 644 "$TEMPLATES/certbot-cron" "$renewal"
    fi
    sysrc cloud_notify_push_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    if [ "$antivirus_active" = 1 ]; then
        sysrc clamav_clamd_enable=YES clamav_freshclam_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    fi
    service cron onestart < /dev/null
    service cron onestatus < /dev/null >/dev/null 2>&1 \
        || fail 'Cron activation failed.'
    sysrc cron_enable=YES < /dev/null >> "$STATE/nextcloud-finish.log" 2>&1
    cron_fenced=0
    antivirus_active=0
    push_active=0
    printf '%s\n' 'Nextcloud finish complete.'
}

if [ "$mode" = prepare ]; then
    mkdir -m 700 "$STATE" || fail "Nextcloud diagnostics directory already exists or could not be created: $STATE"
else
    [ -d "$STATE" ] && [ ! -L "$STATE" ] && [ "$(stat -f '%u:%Lp' "$STATE")" = 0:700 ] \
        || fail 'Run prepare first in a fresh jail.'
fi
case "$mode" in
    database) previous=prepare ;;
    install) previous=database ;;
    apps) previous=install ;;
    branding|publish) previous=apps ;;
    finish) previous=publish ;;
esac
if [ "$mode" != prepare ]; then
    [ -f "$STATE/$previous/complete" ] || fail "Complete $previous before $mode."
fi
mkdir "$STATE/$mode" || fail "$mode already started or could not be recorded. Inspect $STATE; no phase was replayed."
case "$mode" in install) install_nextcloud ;; *) "$mode" ;; esac
touch "$STATE/$mode/complete"
