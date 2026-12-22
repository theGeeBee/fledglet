# fledglet

fledglet installs Nextcloud on FreeBSD. It sets up a fresh jail using native
tools or Sylve, with optional office editing, Talk HPB/TURN and HaRP. When the
install is done, you manage everything with the usual FreeBSD and Nextcloud
tools. There is no installer service to keep running.

## Try it

This is the `0.1.0-dev` source preview, not a stable release. Use FreeBSD 15+
on amd64 with ZFS and Python 3.11 or later. Set `COMMIT` to the full commit ID
you intend to run and verify it through a trusted source before checkout:

```sh
git clone --branch release --no-checkout https://github.com/theGeeBee/fledglet.git fledglet || exit 1
cd fledglet || exit 1
git checkout --detach "$COMMIT" || exit 1
test "$(git rev-parse HEAD)" = "$COMMIT" || exit 1
sh install.sh plan examples/nextcloud-only.json
```

The example is for previewing a plan, not for applying to your network. To
install, run `sh install.sh` from a root terminal on the FreeBSD host. Choose
what you want to install, enter your network settings, and review the plan
before approving it. The optional **fledglet theme** changes only Nextcloud's
colours and background; you can turn it off.

## What’s been tested

Earlier FreeBSD tests covered installation with both jail managers, file
access, office editing, Talk, and HaRP. Let’s Encrypt issued a certificate
in a separate fixture test, and independent WAN probes verified it on a
temporary HTTPS endpoint. Persistent ACME deployment and renewal, and
activation and editing on commercial editions, have not been verified.

BSD 3-Clause. See [LICENSE](LICENSE) and the
[third-party notices](resources/third-party-notices.md).
