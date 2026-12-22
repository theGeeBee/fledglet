#!/bin/sh
# Source this helper and call pkg_signed_refresh REPOSITORY PKG_COMMAND [ARG ...].
# The caller selects an enabled signed repository and uses the same pkg
# configuration and database for the subsequent install.
pkg_signed_refresh()
(
    refresh_repository=$1
    shift
    LC_ALL=C
    export LC_ALL

    refresh_status=0
    refresh_output=$("$@" update -f -r "$refresh_repository" </dev/null) || refresh_status=$?
    printf '%s\n' "$refresh_output"
    [ "$refresh_status" -eq 0 ] || exit "$refresh_status"

    # pkg can leave an old catalogue in place or wait for another updater
    # and still exit zero. The incremental-update event is emitted only after
    # pkg verifies and imports fresh catalogue data; the exit also checks commit.
    # See libpkg/repo/binary/update.c and src/event.c in FreeBSD pkg.
    if ! printf '%s\n' "$refresh_output" | PKG_REFRESH_REPOSITORY="$refresh_repository" awk '
        BEGIN { prefix = ENVIRON["PKG_REFRESH_REPOSITORY"] " repository update completed. " }
        index($0, prefix) == 1 &&
            substr($0, length(prefix) + 1) ~ /^[0-9]+ packages processed[.]$/ { refreshed = 1 }
        END { exit !refreshed }
    '; then
        printf 'pkg did not report a completed refresh of the signed %s catalogue.\n' "$refresh_repository" >&2
        exit 1
    fi
)
