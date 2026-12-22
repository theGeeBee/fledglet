"""Create an optional normal user through Nextcloud's native CLI worker."""

import json
import re


WORKER = ("/usr/bin/mdo", "-u", "www", "/usr/local/bin/php",
          "-d", "display_errors=0", "-d", "log_errors=0",
          "-d", "zend.exception_ignore_args=1",
          "/usr/local/libexec/cloud-nextcloud-create-user.php")


USERNAME = r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}"


def account(username, password, display_name="", email=""):
    if not isinstance(username, str) or not re.fullmatch(USERNAME, username):
        raise ValueError("Invalid Nextcloud username")
    if (not isinstance(password, str) or not 14 <= len(password) <= 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in password)):
        raise ValueError("Password must contain 14–1024 characters without control characters")
    for value in (display_name, email):
        if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Invalid account details")
    # occ user:add creates the account before setting the display name.
    # The built-in database backend allows 64 characters, and occ skips "0".
    display_name = display_name.strip(" ")
    if len(display_name) > 64 or display_name == "0":
        raise ValueError("Display name must be at most 64 characters and cannot be '0'")
    try:
        password.encode("utf-8")
        display_name.encode("utf-8")
        email_bytes = email.encode("utf-8")
    except UnicodeError:
        raise ValueError("Initial account details must be valid UTF-8") from None
    if email:
        # Reject clearly malformed addresses here; Nextcloud remains authoritative.
        local, _, domain = email_bytes.rpartition(b"@")
        if (len(email_bytes) > 254 or len(local) > 64
                or any(label.startswith(b"-") or label.endswith(b"-") or (label.isascii() and len(label) > 63)
                       for label in domain.split(b"."))
                or not re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"|[^@\s."]+(?:\.[^@\s."]+)*)@[^@\s.]+(?:\.[^@\s.]+)*', email)):
            raise ValueError("Invalid initial user email address")
    return {"username": username, "password": password, "display_name": display_name, "email": email}


def create_user(run, value):
    """Run on the admitted Nextcloud jail; run must keep stdin and output private."""
    result = run(WORKER, input=json.dumps(value), timeout=300)
    if result.returncode:
        raise RuntimeError(f"Initial non-admin account creation failed (exit status {result.returncode}); "
                           "inspect the retained jail before using its generated password")
    try:
        observed = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise RuntimeError("Nextcloud did not confirm initial non-admin account creation; inspect the retained jail") from None
    if (not isinstance(observed, dict) or set(observed) != {"created", "admin"}
            or observed["created"] != value["username"] or observed["admin"] is not False):
        raise RuntimeError("Nextcloud did not confirm initial non-admin account creation; inspect the retained jail")
    return observed
