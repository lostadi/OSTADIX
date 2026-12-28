# iPhone worker

The phone accepts one Hosted V1 document at a time through its own TCP listener. The controller uses OSTADIX's regular node client, mutual TLS 1.3 and the name `iphone16pro`. No SSH, file forwarding, Mac process or Xcode session is used to submit work. A Tailscale relay may carry encrypted packets. Code executes inside the iPhone's Wasm interpreter.

## Submit work

Keep Tailscale connected and open OstadixDesktop. Look for **● MESH**. Open **••• → Mesh worker** for the listening address, the enable switch, and the most recent remote result. The foreground app keeps the display awake while online. Locking the phone, leaving the app or disabling the worker stops accepting work. A computation already running may finish locally. The phone keeps the last result in memory, truncated to 2,048 characters, separate from the editor. The remote receipt includes the full permitted output.

In the OSTADIX MCP tool `o_execute`, set `node` to `iphone16pro` and supply `source` or an existing controller-side `path`. The selected node runs the whole ordinary O document. A missing or unavailable phone is an error. There is no local fallback or automatic retry. This worker does not implement V2 project placement, distributed route scheduling, or a background daemon.

On the paired controller with `octl` and Python 3, start in the app's `WorkerExamples` directory.

```sh
octl node doctor --node iphone16pro
python3 placement.py 2059153324 --source > /tmp/Placement-2059153324.O
octl node run --node iphone16pro /tmp/Placement-2059153324.O > /tmp/placement-receipt.json
python3 -c 'import json,sys; print(json.load(sys.stdin)["outcome"]["value"]["v"]["utf8"])' < /tmp/placement-receipt.json | python3 placement.py 2059153324 --verify
```

The program builds a synthetic seven-layer pipeline from the seed, solves the energy-constrained CPU/GPU assignment by dynamic programming, then replays the winner. The verifier enumerates all 128 assignments. Microsecond figures inside the output are modeled quantities. For execution time subtract the receipt's start timestamp from its finish timestamp. The phone performs the scheduling computation in Wasm and does not dispatch these example layers to Metal.

## Provision a new installation once

Skip this section for the already paired phone. Private keys do not ship in this project. This procedure uses a controller with the Python `cryptography` package, OSTADIX's `octl`, and an SSH route to the signing Mac. First install the development app via `Install.command`. Use one unlocked iPhone 16 Pro with Developer Mode and a trusted development account. Save edits before the pairing tool restarts this app. From the controller, set the signing Mac's SSH name in `SIGNING_MAC`, the controller's private IPv4 address in `CONTROLLER_IP`, and start in `apps/ios-desktop`.

```sh
umask 077
work=$(mktemp -d)
python3 Scripts/pair_worker.py issue "$work/pair" "$CONTROLLER_IP"
ssh "$SIGNING_MAC" 'cd ~/OstadixDesktop/apps/ios-desktop && bash Scripts/pair_phone.sh' < "$work/pair/pair.json"
```

Set `PHONE_IP` to the private IP shown by the pairing tool, excluding the port. The worker prefers a Tailscale IPv4 address on a VPN interface, then a private Wi-Fi address. Inbound traffic from the controller must be allowed by the network. Approval of local network access may be required for Wi-Fi.

```sh
python3 Scripts/pair_worker.py register "$work/pair" "$PHONE_IP"
octl node doctor --node iphone16pro
```

The controller issues an isolated CA and two leaf certificates valid for about one year. The CA private key is discarded. The signing Mac receives only the phone bundle over SSH and uses a private temporary file with automatic cleanup. The app reads the UUID-addressed transfer from its private temporary directory at debug launch, deletes it after import and stores the identity under protected Application Support, excluded from backup. The controller retains its own private key. The app accepts only a permitted controller IP with the paired client certificate. The TLS server uses port 7337. Registration checks the live server profile before installing the peer and removing staged files. If registration fails, keep the staging directory private, retry after fixing connectivity, then remove the temporary copies. Do not publish pairing bundles or check them into Git.

A new phone address can be registered using the existing controller keys. Set `PHONE_IP` from the phone panel, then use the existing peer directory as input.

```sh
python3 Scripts/pair_worker.py register "${XDG_CONFIG_HOME:-$HOME/.config}/ostadix/peers/iphone16pro" "$PHONE_IP"
```

This updates only the address after verifying the paired identity. The phone will not silently replace an existing pairing. Keep the app and renew its personal signing profile with the same bundle ID. A different certificate pair requires a fresh enrollment. Back up documents before removing any app.

## Verification

Run `Scripts/test_worker.sh` from the app directory on a development host. It creates disposable test identities, rejects an unpaired client and checks the native profile, readiness test, expiration, output cap, shell rejection, a complete placement job, and shutdown over loopback. The physical runs in the delivery archive have independent source hashes and V1 receipts. V1 receipts use digests and an authenticated transport. They do not carry a hardware attestation or a standalone digital signature.
