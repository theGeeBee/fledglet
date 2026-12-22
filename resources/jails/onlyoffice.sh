#!/bin/sh

# In a fresh FreeBSD VNET jail on the administrator-selected network, run
# once with {"jwt_secret":"<64 hex characters>"} on stdin. The private payload
# supplies runtime.json, the ONLYOFFICE renderer/templates and font policy,
# optionally fonts/ and tls/ca.pem. Stage mode-0600 plugin-selection as one
# LF-terminated line of reviewed slugs, or one empty line for no plugins.
# For a nonempty selection, stage the separate plugin worker and its artifacts.
# Also stage root-only package-settings: the repository on one line, matching
# runtime.json. The listener address is read only from validated runtime.json.
set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
LC_ALL=C
export PATH LC_ALL PYTHONDONTWRITEBYTECODE=1
umask 077

fail() {
	printf '%s\n' "ONLYOFFICE: $*" >&2
	exit 1
}

# Bound native service control without killing successfully daemonized children.
# A failed control command is distinct from a native status of stopped.
service() {
	case "$2" in
		onestatus) control_seconds=10 ;;
		onestart) control_seconds=60 ;;
	esac
	control_result=0
	# shellcheck disable=SC2016 # The inner shell receives the service arguments.
	/usr/bin/timeout -f -k 5s "${control_seconds}s" /bin/sh -c '
		/usr/sbin/service "$@" < /dev/null
		native_status=$?
		case "$native_status:$2" in 0:*) exit 0 ;; 1:onestatus) exit 42 ;; *) exit 70 ;; esac
	' service-control "$@" </dev/null >> "$LOGS/service-control.log" 2>&1 || control_result=$?
	case "$2:$control_result" in
		*:0) return 0 ;;
		onestatus:42) return 1 ;;
		*) printf '%s\n' "ONLYOFFICE: $1 $2 failed or timed out; inspect the jail." >&2; exit 70 ;;
	esac
}

# Use the selected official signed repository for this operation. Neither the
# calling environment nor site pkg settings can change its trust configuration.
pkg() {
	/usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/local/sbin/pkg -C /dev/null -R "$LOGS/repo" "$@"
}

prepare_repository() {
	mkdir "$LOGS/repo"
	cat > "$LOGS/repo/office.conf" <<EOF
FreeBSD-ports: {
  url: "pkg+https://pkg.FreeBSD.org/\${ABI}/${repository}",
  mirror_type: "srv",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
EOF
	if [ ! -e /usr/local/sbin/pkg ] && [ ! -L /usr/local/sbin/pkg ]; then
		(umask 022; /usr/bin/env -i PATH="$PATH" LC_ALL=C REPOS_DIR="$LOGS/repo" \
			/usr/sbin/pkg bootstrap -y -r FreeBSD-ports) > "$LOGS/bootstrap.log" 2>&1 \
			|| fail "Cannot bootstrap signed FreeBSD packages."
	fi
	[ -x /usr/local/sbin/pkg ] || fail "The native package manager is missing or not executable."
	# Force a signed refresh: an existing FreeBSD-ports cache may belong to a
	# different branch or site. Use that catalogue for selection and install.
	# shellcheck source=scripts/pkg-signed-refresh.sh
	. "$PAYLOAD/scripts/pkg-signed-refresh.sh"
	pkg_signed_refresh FreeBSD-ports pkg > "$LOGS/update.log" 2>&1 \
		|| fail "Cannot refresh the signed ${repository} package catalogue."
	if [ ! -x /usr/local/bin/python3 ]; then
		# An inherited pkg can upgrade and re-exec. Let the replacement
		# rebuild its catalogue from the same signed repo before reading consent.
		(umask 022; pkg install -y -r FreeBSD-ports python3) > "$LOGS/python.log" 2>&1 \
			|| fail "Cannot install the signed Python package used for input validation and rendering."
	fi
}

prepare_packages() {
	if [ "$accept_microsoft_fonts" != true ]; then
		pkg rquery -U -r FreeBSD-ports '%dn' www/onlyoffice-documentserver \
			> "$LOGS/office-dependencies" 2> "$LOGS/dependencies.log" \
			|| fail "Cannot determine whether the ONLYOFFICE package requires Microsoft webfonts."
		if grep -Fx webfonts "$LOGS/office-dependencies" >/dev/null; then
			fail "ONLYOFFICE requires Microsoft webfonts. Review the EULA and explicitly select accept_microsoft_fonts."
		else
			[ "$?" -eq 1 ] || fail "Cannot inspect the Microsoft webfonts dependency list."
		fi
	fi

	# c-ares and libuv supply runtime libraries used by the port's bundled Node.
	set -- www/onlyoffice-documentserver fontconfig dns/c-ares devel/libuv
	if [ "$font_profile" = comprehensive ]; then
		pkg rquery -a -U -r FreeBSD-ports '%n' > "$LOGS/catalogue-names" 2> "$LOGS/fonts-catalogue.log" \
			|| fail "Cannot list packages in the signed font catalogue."
	fi
	while read -r selection name extra; do
		case "$selection" in
			''|\#*) continue ;;
			required|optional) ;;
			*) fail "Invalid font package policy." ;;
		esac
		case "$name" in
			''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.+-]*) fail "Invalid font package name." ;;
		esac
		[ -z "$extra" ] || fail "Unexpected fields in font package policy."
		if [ "$selection" = optional ]; then
			[ "$font_profile" = comprehensive ] || continue
			if grep -Fx "$name" "$LOGS/catalogue-names" >/dev/null; then
				:
			else
				[ "$?" -eq 1 ] || fail "Cannot inspect the catalogue entry for optional font: $name"
				printf 'ONLYOFFICE: optional font package unavailable: %s\n' "$name" >&2
				continue
			fi
		fi
		set -- "$@" "$name"
	done < "$PAYLOAD/resources/packages/fonts.txt"
	(umask 022; pkg install -y -U -r FreeBSD-ports "$@") > "$LOGS/install.log" 2>&1 \
		|| fail "Cannot install the selected ONLYOFFICE and font packages."
}

healthcheck() {
	attempt=0
	until /usr/bin/timeout -f -k 2s 10s python3 "$OFFICE" check-health --address "$onlyoffice_ip" >/dev/null 2>&1; do
		attempt=$((attempt + 1))
		[ "$attempt" -lt 60 ] || fail "nginx healthcheck failed; inspect the ONLYOFFICE and nginx logs."
		sleep 2
	done
	for process in ds:docservice ds:metrics; do
		status=$(supervisorctl -c /usr/local/etc/supervisord.conf status "$process") \
			|| fail "ONLYOFFICE process $process is not running."
		printf '%s\n' "$status" | awk -v name="$process" '$1 == name && $2 == "RUNNING" {ok=1} END {exit !ok}' \
			|| fail "ONLYOFFICE process $process is not RUNNING."
	done
	service supervisord onestatus || fail "Supervisor is not running."
	service nginx onestatus || fail "nginx is not running."
}

check_listeners() {
	listeners=$(/usr/bin/sockstat --libxo=json -46l -P tcp,udp -p 8000,8081,8125,8126) \
		|| fail "Cannot observe the started ONLYOFFICE listeners."
	printf '%s\n' "$listeners" | python3 "$OFFICE" check-listeners --address "$onlyoffice_ip"
}

[ "$#" -eq 0 ] || fail "Supply public runtime.json and JWT-only JSON on stdin; no arguments are accepted."
[ "$(uname -s)" = FreeBSD ] || fail "The selected FreeBSD target is required."
[ "$(id -u </dev/null)" -eq 0 ] || fail "Run as root inside the ONLYOFFICE jail."
[ "$(sysctl -n security.jail.jailed </dev/null)" = 1 ] || fail "This worker must run inside a jail."
if [ "${_cloud_worker_limit_pid:-}" != "$$" ]; then
	exec /usr/bin/env _cloud_worker_limit_pid="$$" /usr/bin/limits -B -c 0 /bin/sh "$0"
fi
unset _cloud_worker_limit_pid
if [ "${CLOUD_OFFICE_LOCKED:-}" != yes ]; then
	exec lockf -t 0 /var/run/fledglet-onlyoffice.lock \
		env CLOUD_OFFICE_LOCKED=yes /bin/sh "$0"
fi
unset CLOUD_OFFICE_LOCKED

PAYLOAD=/root/fledglet
RUNTIME="$PAYLOAD/runtime.json"
PACKAGE_SETTINGS="$PAYLOAD/package-settings"
OFFICE="$PAYLOAD/installer/office.py"
PLUGIN_SELECTION="$PAYLOAD/plugin-selection"
PLUGIN_WORKER="$PAYLOAD/installer/plugins.py"
OO_ETC=/usr/local/etc/onlyoffice/documentserver
OO_WWW=/usr/local/www/onlyoffice/documentserver
LOGS=
started=

cleanup() {
	result=$?
	if [ -n "$LOGS" ]; then
		# Rendered JSON contains credentials; keep only private diagnostics
		# after an ordinary failure, and nothing on success.
		rm -rf "$LOGS/rendered" "$LOGS/repo"
		rm -f "$LOGS/credential"
		if [ "$result" -eq 0 ]; then
			rm -rf "$LOGS"
		else
			# Do not leave a failed fresh service up or rely on host
			# filtering to contain an unexpected application bind.
			for name in $started; do
				/usr/bin/timeout -f -k 5s 30s /usr/sbin/service "$name" onestop \
					>> "$LOGS/service-control.log" 2>&1 ||
					printf 'ONLYOFFICE: could not confirm %s stopped; inspect the jail.\n' "$name" >&2
			done
			printf 'ONLYOFFICE: install failed; inspect %s and native service logs.\n' "$LOGS" >&2
		fi
	fi
	exit "$result"
}
trap 'cleanup </dev/null' 0
trap 'exit 1' HUP INT TERM

read_plugin_selection() {
	[ -f "$PLUGIN_SELECTION" ] && [ ! -L "$PLUGIN_SELECTION" ] \
		&& [ "$(stat -f '%u:%Lp:%l' "$PLUGIN_SELECTION")" = 0:600:1 ] \
		|| fail "A protected, regular plugin-selection file is required."
	selection_size=$(stat -f '%z' "$PLUGIN_SELECTION") || fail "Cannot size plugin-selection."
	[ "$selection_size" -le 4096 ] \
		&& IFS= read -r plugin_selection < "$PLUGIN_SELECTION" \
		&& [ "$selection_size" -eq "$((${#plugin_selection} + 1))" ] \
		|| fail "plugin-selection must contain exactly one LF-terminated line."
}

require_fresh_principal() {
	# Check the local account files that pkg will update as well as native
	# lookups, which can resolve names not present in those files.
	if grep '^onlyoffice:' /etc/master.passwd /etc/group >/dev/null; then
		fail "An ONLYOFFICE service user or group already exists."
	else
		[ "$?" -eq 1 ] || fail "Cannot inspect the local user and group databases."
	fi
	for database in passwd group; do
		if /usr/bin/getent "$database" onlyoffice >/dev/null; then
			fail "An ONLYOFFICE service user or group already resolves in $database."
		else
			[ "$?" -eq 2 ] || fail "Cannot look up the ONLYOFFICE service identity in $database."
		fi
	done
}

verify_package_principal() {
	office_uid=$(/usr/bin/id -u onlyoffice) || fail "The package did not create an effective ONLYOFFICE user."
	office_gid=$(/usr/bin/id -g onlyoffice) || fail "Cannot resolve the ONLYOFFICE primary group."
	group=$(/usr/bin/id -gn onlyoffice) || fail "The package did not create an effective ONLYOFFICE group."
	[ "$group" = onlyoffice ] || fail "The effective ONLYOFFICE group does not match the service account's primary group."
	# Check for other local recipients of the JWT through the service UID
	# or group. Do not interpret the jail's name-service policy.
	awk -F: -v uid="$office_uid" -v gid="$office_gid" '
		$1 == "onlyoffice" {matches++; if ($3 != uid || $4 != gid) bad=1}
		$1 != "onlyoffice" && ($3 == uid || $4 == gid) {bad=1}
		END {exit !(uid ~ /^[0-9]+$/ && gid ~ /^[0-9]+$/ && uid != 0 && gid != 0 &&
			matches == 1 && !bad)}
	' /etc/master.passwd || fail "Cannot confirm a dedicated ONLYOFFICE UID and primary GID."
	awk -F: -v gid="$office_gid" '
		$1 == "onlyoffice" {matches++; if ($3 != gid || ($4 != "" && $4 != "onlyoffice")) bad=1}
		$1 != "onlyoffice" && $3 == gid {bad=1}
		END {exit !(matches == 1 && !bad)}
	' /etc/group || fail "Cannot confirm that the ONLYOFFICE group is dedicated to the service account."
}

preflight() {
	[ -d "$PAYLOAD" ] && [ ! -L "$PAYLOAD" ] && [ "$(stat -f '%u:%Lp' "$PAYLOAD")" = 0:700 ] \
		|| fail "The payload directory must be root-owned mode 0700."
	[ -f "$RUNTIME" ] && [ ! -L "$RUNTIME" ] || fail "A regular public runtime.json is required."
	case "$(stat -f '%u:%Lp' "$RUNTIME")" in
		0:600|0:400) ;;
		*) fail "runtime.json must be root-owned and mode 0600 or 0400." ;;
	esac
	[ "$(stat -f '%z' "$RUNTIME")" -le 65536 ] || fail "runtime.json is too large."
	read_plugin_selection
	require_fresh_principal

	# The branch selects signed bootstrap packages before Python is present.
	[ -f "$PACKAGE_SETTINGS" ] && [ ! -L "$PACKAGE_SETTINGS" ] \
		|| fail "A regular ONLYOFFICE package-settings file is required."
	case "$(stat -f '%u:%Lp' "$PACKAGE_SETTINGS")" in
		0:600|0:400) ;;
		*) fail "package-settings must be root-owned and mode 0600 or 0400." ;;
	esac
	[ "$(stat -f '%z' "$PACKAGE_SETTINGS")" -le 64 ] || fail "package-settings is too large."
	repository=$(cat "$PACKAGE_SETTINGS") || fail "Cannot read ONLYOFFICE package-settings."
	case "$repository" in latest|quarterly) ;; *) fail "Invalid ONLYOFFICE package repository." ;; esac
	for path in /var/db/onlyoffice /usr/local/www/onlyoffice/Data; do
		[ -e "$path" ] || [ -L "$path" ] || continue
		[ -d "$path" ] && [ ! -L "$path" ] || fail "Unsafe ONLYOFFICE data directory: $path"
		contents=$(find "$path" -mindepth 1 -maxdepth 1 ! -name .zfs -print) \
			|| fail "Cannot inventory ONLYOFFICE data: $path"
		[ -z "$contents" ] || fail "ONLYOFFICE data must be empty for a fresh install: $path"
	done
	[ ! -L "${OO_WWW%/*}" ] || fail "Substituted ONLYOFFICE application parent: ${OO_WWW%/*}"
	for path in "$OO_WWW" /usr/local/etc/onlyoffice /usr/local/etc/nginx/nginx.conf \
		/usr/local/etc/supervisord.conf /var/log/onlyoffice /var/log/supervisord.log \
		/usr/local/share/fonts/cloud-custom /usr/local/etc/newsyslog.conf.d/onlyoffice-nginx.conf; do
		[ ! -e "$path" ] && [ ! -L "$path" ] || fail "Existing ONLYOFFICE service file or directory: $path"
	done
	if [ -x /usr/local/sbin/pkg ]; then
		installed_origins=$(/usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/local/sbin/pkg -C /dev/null query -a '%o') \
			|| fail "Cannot read the installed package database."
		if grep -Ex '(www/onlyoffice-documentserver|www/nginx(-devel)?|sysutils/py-supervisor)' >/dev/null <<EOF
$installed_origins
EOF
		then
			fail "ONLYOFFICE, nginx or Supervisor is already installed in this jail."
		else
			[ "$?" -eq 1 ] || fail "Cannot inspect installed package origins for conflicts."
		fi
	fi
	ca_file=
	if [ -e "$PAYLOAD/tls/ca.pem" ] || [ -L "$PAYLOAD/tls/ca.pem" ]; then
		[ -f "$PAYLOAD/tls/ca.pem" ] && [ ! -L "$PAYLOAD/tls/ca.pem" ] || fail "CA must be a regular certificate bundle."
		ca_file="$PAYLOAD/tls/ca.pem"
	fi
}

prepare_native() {
	prepare_packages
	verify_package_principal

	# The native profile embeds conversion; these files are the inputs the
	# helper and renderer actually edit. Reject changed layouts before edits.
	for path in "${OO_ETC}/local.json" "${OO_ETC}/nginx/ds.conf" "${OO_ETC}/nginx/ds-ssl.conf" \
		"${OO_ETC}/nginx/includes/ds-docservice.conf" \
		"${OO_ETC}/supervisor/ds.conf" "${OO_ETC}/supervisor/ds-docservice.conf" "${OO_ETC}/supervisor/ds-metrics.conf"; do
		[ -f "$path" ] && [ ! -L "$path" ] || fail "A required native configuration file is missing or unsafe: $path"
	done
	for path in /var/db/onlyoffice/documentserver/App_Data/cache/files \
		/var/db/onlyoffice/documentserver/App_Data/docbuilder /usr/local/www/onlyoffice/Data \
		/var/log/onlyoffice/documentserver/docservice /var/log/onlyoffice/documentserver/metrics; do
		install -d -o onlyoffice -g onlyoffice -m 755 "$path"
	done

	# Current package secure-link/cache option loops do not advance their
	# arguments. Use their environment switch, and the font helper's
	# positional flag, to avoid touching running services.
	chmod 600 "$OO_ETC/local.json" "$OO_ETC/nginx/ds.conf" "$OO_ETC/nginx/ds-ssl.conf"
	(umask 022; RESTART_CONDITION=false sh -e /usr/local/bin/documentserver-update-securelink) \
		> "$LOGS/securelink.log" 2>&1 || fail "Secure-link helper failed."
	chown root:wheel "$OO_ETC/nginx/ds-ssl.conf"
	chmod 600 "$OO_ETC/nginx/ds-ssl.conf"

	python3 "$OFFICE" install-fonts --runtime "$RUNTIME" --font-source "$PAYLOAD/fonts" \
		> "$LOGS/custom-fonts.log" 2>&1 || fail "Custom font validation or copy failed."
	(umask 022; fc-cache -f) > "$LOGS/font-cache.log" 2>&1 || fail "Fontconfig cache generation failed."
	(umask 022; sh -e /usr/local/bin/documentserver-generate-allfonts true) > "$LOGS/fonts.log" 2>&1 \
		|| fail "ONLYOFFICE font generation failed."
	(umask 022; RESTART_CONDITION=false sh -e /usr/local/bin/documentserver-flush-cache) \
		> "$LOGS/cache.log" 2>&1 || fail "ONLYOFFICE cache generation failed."
	fc-list --format '%{family}\n' > "$LOGS/font-families" 2> "$LOGS/fontconfig.log" \
		|| fail "Cannot query available font families."
	python3 "$OFFICE" check-fonts < "$LOGS/font-families" > "$LOGS/font-check.log" 2>&1 \
		|| fail "Required core fonts or generated font outputs are missing."
}

install_plugins() {
	[ -n "$plugin_selection" ] || return 0
	# The separate worker reads the staged selection, verifies the artifacts
	# and checks compatibility against the actual installed Docs version.
	version=$(pkg query '%v' www/onlyoffice-documentserver) || fail "Cannot read the installed Docs version for plugins."
	version=$(printf '%s\n' "$version" | sed -E 's/(_[0-9]+)?(,[0-9]+)?$//')
	[ -d "$OO_WWW" ] && [ ! -L "$OO_WWW" ] || fail "Unsafe document-server directory."
	case "$(stat -f '%u:%g:%Lp' "$OO_WWW")" in
		"${office_uid}:${office_gid}:755"|"0:${office_gid}:755") ;;
		*) fail "Unexpected document-server directory ownership or mode." ;;
	esac
	chown root:onlyoffice "$OO_WWW"
	/usr/bin/timeout -f -k 5s 300s python3 "$PLUGIN_WORKER" --selection-file "$PLUGIN_SELECTION" --cache "$PAYLOAD/plugin-artifacts" \
		--docs-version "$version" --root "$OO_WWW/sdkjs-plugins" \
		> "$LOGS/plugins.log" 2>&1 || fail "Cannot install the selected ONLYOFFICE plugins; inspect plugins.log."
}

preflight </dev/null
LOGS=$(mktemp -d /var/log/onlyoffice-install.XXXXXX </dev/null)
prepare_repository </dev/null
settings=$(python3 "$OFFICE" check-inputs --runtime "$RUNTIME" --credential-file "$LOGS/credential" \
	2> "$LOGS/input.log") || fail "Invalid public runtime settings or JWT-only credential input."
exec </dev/null
read -r validated_repository onlyoffice_ip font_profile accept_microsoft_fonts <<EOF
$settings
EOF
[ "$validated_repository" = "$repository" ] || fail "The validated repository differs from preflight."
prepare_native </dev/null
install_plugins </dev/null
staging="$LOGS/rendered"
set -- prepare --runtime "$RUNTIME" --staging "$staging"
if [ -n "$ca_file" ]; then set -- "$@" --ca-file "$ca_file"; fi
python3 "$OFFICE" "$@" < "$LOGS/credential" > "$LOGS/render.log" 2>&1 \
	|| fail "Cannot render ONLYOFFICE configuration from the public settings and JWT."
rm -f "$LOGS/credential"

install -S -o root -g onlyoffice -m 640 "$staging/local.json" "$OO_ETC/local.json"
install -S -o root -g wheel -m 600 "$staging/ds.conf" "$OO_ETC/nginx/ds.conf"
install -S -o root -g wheel -m 644 "$staging/ds-docservice.conf" "$OO_ETC/nginx/includes/ds-docservice.conf"
for name in ds ds-docservice ds-metrics; do
	install -S -o root -g wheel -m 600 "$staging/supervisor-${name}.conf" "$OO_ETC/supervisor/${name}.conf"
done
if [ -n "$ca_file" ]; then
	install -S -o root -g wheel -m 644 "$staging/nextcloud-ca.pem" "$OO_ETC/nextcloud-ca.pem"
fi
install -S -o root -g wheel -m 644 "$staging/nginx.conf" /usr/local/etc/nginx/nginx.conf
install -S -o root -g wheel -m 600 "$staging/supervisord.conf" /usr/local/etc/supervisord.conf
install -d -o root -g wheel -m 755 /var/run/supervisor /usr/local/etc/newsyslog.conf.d
install -S -o root -g wheel -m 644 "$staging/nginx-newsyslog.conf" /usr/local/etc/newsyslog.conf.d/onlyoffice-nginx.conf
python3 "$OFFICE" check-secrets > "$LOGS/deployed.log" 2>&1 \
	|| fail "Check native JWT and secure-link file permissions and settings."
rm -rf "$staging"
nginx -t > "$LOGS/nginx.log" 2>&1 || fail "nginx configuration validation failed."
newsyslog -n -f /usr/local/etc/newsyslog.conf.d/onlyoffice-nginx.conf > "$LOGS/rotation.log" 2>&1 \
	|| fail "Log rotation configuration validation failed."

# Set the native supervisor account before startup; enable startup only
# after observing the required application behavior.
sysrc supervisord_user=root > "$LOGS/rc.log" 2>&1 || fail "Cannot configure native Supervisor."
started=supervisord
service supervisord onestart
started="nginx supervisord"
service nginx onestart
healthcheck
check_listeners
sysrc supervisord_enable=YES nginx_enable=YES >> "$LOGS/rc.log" 2>&1 \
	|| fail "Cannot enable native ONLYOFFICE services."
printf '%s\n' "ONLYOFFICE jail ready."
