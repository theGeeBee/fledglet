"""Dispatch application commands into a known, running FreeBSD jail."""

import re

from .native_run import PrivateCommandError


_PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"
_JAIL_DEVICES = {
    "null", "zero", "crypto", "random", "urandom", "ptmx", "pts", "pts/*",
    "fd", "fd/*", "stdin", "stdout", "stderr", "fuse", "zfs", "pf", "bpf", "bpf*",
}


def require_restricted_devfs(output, number):
    """Verify the effective device filter selected for a native jail start.

    Mounting with a missing ruleset creates an empty one rather than failing.
    Follow only that ruleset's effective includes and require a hide baseline,
    without requiring a particular rule order or administrator file layout.
    """
    depth = int(output("/sbin/sysctl", "-n", "vfs.devfs.rule_depth"))
    rules = {}

    def hides_all(number, depth, ancestors):
        if number in ancestors:
            raise ValueError(f"Recursive include in the selected devfs ruleset {number}")
        if number not in rules:
            observed = output("/sbin/devfs", "rule", "-s", number, "show")
            rules[number] = [line.split()[1:] for line in observed.splitlines()]
        hidden = False
        for rule in rules[number]:
            if rule == ["hide"]:
                hidden = True
            elif len(rule) == 2 and rule[0] == "include" and rule[1].isascii() and rule[1].isdigit():
                if depth > 0:
                    hidden = hides_all(rule[1], depth - 1, ancestors | {number}) or hidden
            elif "include" not in rule and "unhide" not in rule:
                # Conditional hides and metadata changes cannot expose a device.
                continue
            elif len(rule) >= 3 and rule[0] == "path" and rule[2] == "unhide" and "include" not in rule:
                path = rule[1]
                if path in _JAIL_DEVICES or re.fullmatch(r"[pt]ty[p-sP-Sl-oL-O]\*", path):
                    continue
                raise ValueError(f"Selected devfs ruleset {number} exposes an unverified device: {path}")
            else:
                raise ValueError(f"Cannot establish device isolation for the selected devfs ruleset {number}")
        return hidden

    if not hides_all(str(number), depth, set()):
        raise ValueError(f"Load a restrictive native jail devfs ruleset {number} before starting the jail")


def bind(runner, observe, expected):
    """Return a worker runner pinned to the live identity from a native manager.

    observe reports actual live identity, absence or dying state and raises on
    observation failure. Numeric jexec avoids resolving a replacement jail by
    name; the two observations are not an atomic kernel transaction.
    """
    jid = expected.get("jid")
    if type(jid) is not int or jid < 1 or expected.get("dying") is not False:
        raise ValueError("A live, numeric jail identity is required")
    expected = dict(expected)

    def run(argv, *, input=None, timeout=300):
        if observe() != expected:
            raise ValueError("The selected jail is no longer running with the same identity")
        try:
            result = runner.run("/usr/sbin/jexec", str(jid), *argv, input="" if input is None else input,
                                timeout=timeout, hide_output=True, check=False, env={"PATH": _PATH})
        finally:
            if observe() != expected:
                raise ValueError("Jail identity changed during worker execution; inspect state before retrying")
        if result.returncode:
            raise PrivateCommandError(f"jail command failed (exit status {result.returncode})")
        return result

    return run
