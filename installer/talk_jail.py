"""Stage, install and observe the native Talk worker using a checked jail runner."""

import json
import secrets

from . import application, jail_staging, nextcloud_worker, talk
from .paths import PROJECT_ROOT


WORKER = ("/bin/sh", "/root/fledglet/resources/jails/talk.sh")
_FILES = (
    "installer/__init__.py", "installer/talk.py", "resources/jails/talk.sh",
    "resources/jails/talk-runtime.py", "scripts/pkg-signed-refresh.sh",
    *("resources/templates/talk/" + name for name in (
        "cloud-talk-log-reopen.sh", "cloud_talk_runtime.rc", "events.jcfg", "janus.jcfg",
        "nats.conf", "signaling.conf", "turnserver.conf", "videoroom.jcfg", "websockets.jcfg",
    )),
)


def install(root, run, public, *, direct, ca=None):
    files = {path: (PROJECT_ROOT / path).read_bytes() for path in _FILES}
    files["runtime.json"] = json.dumps(talk.runtime_public(public)).encode()
    if ca is not None:
        files["tls/ca.pem"] = ca
    jail_staging.stage(root, files)
    if direct:
        jail_staging.private_hostname(root, public.realm, public.nextcloud_ip)
    private = talk.TalkSecrets(secrets.token_hex(32), secrets.token_hex(32), secrets.token_hex(32),
                               secrets.token_urlsafe(24))
    run((*WORKER, "prepare"), timeout=3600)
    run((*WORKER, "configure"), input=talk.configure_stdin(private), timeout=300)
    return {"signaling_secret": private.talk_signaling_secret, "turn_secret": private.talk_turn_secret}


def verify(run, run_nc, public, *, direct, installed_ca=""):
    run((*WORKER, "verify"), timeout=90)
    application.verify_talk_callback(run, public_url=public.backend_url,
                                     callback_address=public.nextcloud_ip if direct else "")
    welcome = nextcloud_worker.https_json(run_nc, public.signaling_url + "api/v1/welcome", installed_ca)
    if not isinstance(welcome, dict) or welcome.get("nextcloud-spreed-signaling") != "Welcome":
        raise ValueError("The reviewed HTTPS proxy did not return the Talk signaling welcome response")
