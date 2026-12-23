# fledglet

fledglet installs Nextcloud on FreeBSD. It sets up a fresh jail using native
tools or Sylve, with optional office editing, Talk HPB/TURN and HaRP. When the
install is done, you manage everything with the usual FreeBSD and Nextcloud
tools. There is no installer service to keep running.

## Try it

This is the `0.1.0-dev` source preview, not a stable release. Use FreeBSD 15+
on amd64 with ZFS and Python 3.11 or later. Replace `REVIEWED_COMMIT_ID` with
the full commit ID you’ve verified:

```sh
git clone https://github.com/theGeeBee/fledglet.git &&
cd fledglet &&
git checkout --detach REVIEWED_COMMIT_ID
```

Run the installer from a root terminal on the FreeBSD host.

### 1. Terminal wizard (default)

```sh
sh install.sh
```

Choose what to install, enter your network settings, and review the plan
before approving it. The optional **fledglet theme** changes only Nextcloud's
colours and background; you can turn it off.

### 2. Browser installer

```sh
sh install.sh serve
```

Open `http://127.0.0.1:8765/` and enter the token shown in the terminal.
If you’re connecting from another machine, start the installer in an SSH
session with a local tunnel:

```sh
ssh -L 127.0.0.1:8765:127.0.0.1:8765 root@installer-host
```

### 3. Saved recipe (CLI)

Copy `examples/nextcloud-only.json` to `$HOME/fledglet.json` and edit the
copy for your host. Preview it, then start the install:

```sh
sh install.sh plan "$HOME/fledglet.json" &&
sh install.sh install --config "$HOME/fledglet.json"
```

A saved recipe skips the wizard. This preview still asks you to review and
approve the install; unattended Apply isn’t supported.

## What’s been tested

Earlier FreeBSD tests covered installation with both jail managers, file
access, office editing, Talk, and HaRP. Let’s Encrypt issued a certificate
in a separate fixture test, and independent WAN probes verified it on a
temporary HTTPS endpoint. Persistent ACME deployment and renewal, and
activation and editing on commercial editions, have not been verified.

BSD 3-Clause. See [LICENSE](LICENSE) and the
[third-party notices](resources/third-party-notices.md).
