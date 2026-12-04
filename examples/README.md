# Examples

Two complete programs that show how to build a client with the `datum_connect` package. They are examples, not supported tools: read them for the wiring, copy what you need, and build your application in its own repository.

| Example             | What it shows                                                                                                                                                                                                                                                            | Needs                                            |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------ |
| [tunnel](tunnel.py) | A VPN-style client, the shape datum-connect takes: `Client` with the MASQUE configuration, `Device.tun` for the device, an `events()` loop that applies each network with `Network.apply`, and the errors that end the run. It can run one command once the tunnel is up | Linux, root (or `CAP_NET_ADMIN`), `/dev/net/tun` |
| [probe](probe.py)   | A client over a packet I/O device (`PacketDevice`), once per transport: ICMPv6 echo requests in through `PacketDevice.send`, replies out through its packet handler. The quickest check of a provider and a credential                                                   | No root and no TUN interface                     |

[common](common.py) holds the flags both share. It is example code, not part of the SDK's API.

Creating a client takes a `Config` and a credential source. Every problem with the configuration raises `InvalidConfigError` when the client is created, before anything connects:

```python
import datum_connect as dc

config = dc.Config(authority="masque.example.net", vpc="example-namespace/example-vpc")
with dc.Client(config, dc.GrantSource.file("grant.json")) as client:  # reread on every attempt
    ...
```

## Run

Copy `.env.example` in the repository root to `.env` and fill it in. The `example:*` tasks read it, and the examples read every `MASQUE_*` variable directly. `.gitignore` keeps `.env` out of version control; keep grant files and certificates out too.

```sh
task example:probe                               # ping MASQUE_PROBE_TO on h3, then h2
task example:tunnel                              # join the VPC and press Ctrl-C to leave
task example:tunnel -- ping -c 3 2001:db8:ff::1   # run one command through the tunnel
```

`example:tunnel` runs the program with `sudo -E`. The tasks use `DATUM_CONNECT_LIBRARY` when set and otherwise build the library from the selected connect-rust checkout. After [installing the library and package](../README.md#installing), you can also run the scripts directly. Supply your settings as flags or export the corresponding `MASQUE_*` variables first. Replace the example IPv6 address with your workload's address.

```sh
python examples/probe.py --to 2001:db8:ff::1
sudo -E "$PWD/.venv/bin/python" examples/tunnel.py -- ping -c 3 2001:db8:ff::1
```

In a container, the tunnel needs `--cap-add NET_ADMIN --device /dev/net/tun`, and IPv6 enabled (`--sysctl net.ipv6.conf.all.disable_ipv6=0`).

The tunnel example creates the TUN interface `masque0` and routes the VPC's destinations through it, so while it runs any process on the host reaches gVPC workloads directly.

The probe opens one session per transport, one after the other. The provider refuses a connector's new session with a 503 until it has released the previous one, so the second transport can take up to a minute to come up. `--connect-within` sets the total deadline for each transport, including time spent retrying. It defaults to 90 seconds. Pass `--transport h2` to probe one transport on its own.

`tests/test_examples.py` runs both programs against connect-rust's test provider, the tunnel in a user and network namespace (`unshare -Urn`), so `task test` checks they keep working.

## Configure

Flags with a variable listed below read that variable as their default.

| Flag                | Variable                 | Meaning                                                                                                                                                                   |
| ------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--authority`       | `MASQUE_AUTHORITY`       | The `:authority` the provider expects, exactly as configured there. The provider compares it byte for byte, so don't add `:443` unless it does                            |
| `--endpoint`        | `MASQUE_ENDPOINT`        | `host:port` to dial. Default: the authority on port 443                                                                                                                   |
| `--server-name`     | `MASQUE_SERVER_NAME`     | TLS name to verify. Default: the authority's host                                                                                                                         |
| `--ca`              | `MASQUE_CA_FILE`         | PEM of the CA that signs the provider's certificate. Default: the system's trust store                                                                                    |
| `--vpc`             | `MASQUE_VPC`             | `Galactic-VPC` selector, `namespace/name`. Default: the `vpc` field of the grant JSON, so it's needed only for a bare credential or to override the grant                 |
| `--credential-file` | `MASQUE_CREDENTIAL_FILE` | File with the credential, or the JSON `grant create` prints                                                                                                               |
| `--credential-env`  |                          | The variable holding the credential or grant JSON when there's no file. Default `MASQUE_CREDENTIAL`                                                                       |
| `--transport`       | `MASQUE_TRANSPORT`       | `auto` (default), `h3` or `h2`                                                                                                                                            |
| `--h3-retry`        | `MASQUE_H3_RETRY`        | After falling back to HTTP/2, how long to wait before moving back to HTTP/3 without a reconnect, such as `30s` (the default) or `2m`; negative turns it off (tunnel only) |
| `--log-level`       | `MASQUE_LOG_LEVEL`       | `error`, `warn`, `info` (default), `debug` or `trace`                                                                                                                     |
| `--tun`             | `MASQUE_TUN`             | TUN interface name, default `masque0` (tunnel only)                                                                                                                       |
| `--to`              | `MASQUE_PROBE_TO`        | IPv6 address to ping (probe only)                                                                                                                                         |
| `--connect-within`  |                          | Total time in seconds to wait for each tunnel, including retries (probe only). Default: 90                                                                                |
| `--count`           |                          | Echo requests per transport, from 1 to 65536 (probe only). Default: 5                                                                                                     |
| `--interval`        |                          | Seconds between echo requests (probe only). Default: 0.2                                                                                                                  |

The SDK always verifies the provider's certificate, so there is no flag to skip verification.

### Get a credential

Today an operator issues credentials with the grant authority, inside its pod. The VPC needs a ledger first (once per VPC and cell); see galactic's [`docs/edge/masque-authority.md`](https://github.com/datum-cloud/galactic/blob/main/docs/edge/masque-authority.md).

```sh
kubectl -n masque-system exec deploy/masque-authority -c masque-authority -- \
  /masque-authority grant create --namespace masque-system \
    --vpc <tenant-namespace>/<vpc> --cell <cell> --lifetime 2h \
    --route <vpc-prefix> --ingress-policy <policy> --egress-policy <policy> > grant.json
chmod 600 grant.json
```

`grant.json` holds the credential: keep it out of logs and version control. The examples read it as is, through `GrantSource.file`, and take the VPC to join from its `vpc` field, so `MASQUE_VPC` can stay unset. Retire the connector when you're done: `masque-authority grant retire <connector> --cell <cell>`.

### Get the provider's CA

The provider's certificate comes from a private CA in the cell, so the client needs that CA to verify it. Export it from the certificate's Secret:

```sh
kubectl --context <cell context> -n masque-system get secret masque-provider-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > masque-ca.crt
```

Pass it as `--ca` / `MASQUE_CA_FILE`. It isn't secret: it only lets the client verify the server, and the client presents no certificate of its own. The certificate is issued for `masque-provider.masque-system.svc`, not the listener's address, so also set `MASQUE_SERVER_NAME` to that name. Once the provider has a certificate for a public hostname from a public CA, neither is needed.

## Exit codes

| Code  | probe                                        | tunnel                                                       |
| ----- | -------------------------------------------- | ------------------------------------------------------------ |
| 0     | Every transport tried got at least one reply | Stopped by a signal, or the command after `--` succeeded     |
| 1     | A transport got no reply, or never came up   | The TUN or network setup failed                              |
| 2     | Bad flags or configuration                   | Bad flags or configuration                                   |
| 3     |                                              | The provider refused the credential, even after rereading it |
| 4     |                                              | Another session took over the connector                      |
| 5     |                                              | The provider doesn't support the SDK's contract version      |
| 127   |                                              | The command after `--` could not be started                  |
| other |                                              | The exit status of the command after `--`                    |
