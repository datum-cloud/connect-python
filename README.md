# connect-python

![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-pre--release-orange)

The Datum Connect SDK for Python. It meets the [Datum Connect SDK contract](https://github.com/datum-cloud/enhancements/blob/main/enhancements/networking/connectors/sdks/contract.md), version 0.2.

The SDK connects an application or a device outside Datum's platform to a Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel (RFC 9484), over HTTP/3 with fallback to HTTP/2. It keeps the tunnel up, reports its state, and hands the caller the network to apply.

It is a `ctypes` binding to `libdatum_connect`, the C library built from [connect-rust](https://github.com/datum-cloud/connect-rust). The native library handles MASQUE, reconnects, credential refresh, and packet rules. The binding exposes state and errors through Python objects, exceptions, log records, and iterators using only the Python standard library.

> [!WARNING]
> Pre-release. The C library passes the contract's conformance suite in connect-rust. This package's tests check that the binding carries that behavior through, against connect-rust's test provider, not a real one.

## Installing

Use Python 3.10 or later. Build `libdatum_connect` with [Rust](https://rustup.rs/) from the connect-rust revision tested in [CI](.github/workflows/ci.yaml). From the directory containing your `connect-python` checkout, run these commands on Linux or macOS.

```sh
git clone https://github.com/datum-cloud/connect-rust.git
git -C connect-rust checkout --detach c82d9a2c928c787da8d9f8e1ed23f23f3646a54d
(cd connect-rust && cargo build --locked -p datum-connect-ffi)

cd connect-python
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
export DATUM_CONNECT_LIBRARY="$PWD/../connect-rust/target/debug/libdatum_connect.so"
```

On macOS, use `libdatum_connect.dylib` in the last command. Check the installation with `python -c 'import datum_connect as dc; print(dc.sdk_version(), dc.contract_version())'`. Python CI covers Linux and macOS.

The package loads the C ABI version 2 library from these locations in order.

1. The path in `DATUM_CONNECT_LIBRARY`.
2. `datum_connect/_lib/` in a bundled wheel.
3. The system library path (`ctypes.util.find_library("datum_connect")`).

## Using it

This example joins a gVPC from Linux and applies its assigned address, MTU, and routes to a TUN interface. It requires `/dev/net/tun` and `CAP_NET_ADMIN` or root. Use your provider's authority and a grant issued for the VPC you want to join. For a private CA or distinct TLS name, set `root_cas_pem` or `server_name` in `Config`. See [the example flags and credential setup](examples/README.md).

```python
from datum_connect import Client, Config, Device, GrantSource, grant_vpc

grant = "/etc/datum/grant.json"
vpc = grant_vpc(grant)
if vpc is None:
    raise ValueError("The grant must name a VPC")

config = Config(authority="masque.example.net", vpc=vpc)
ifname = "datum0"
with Device.tun(ifname) as tun, Client(config, GrantSource.file(grant)) as client:
    client.start(tun)
    try:
        for event in client.events():
            if event.network is not None:
                event.network.apply(ifname)
        client.wait()
    except KeyboardInterrupt:
        pass
```

`client.wait()` raises terminal errors such as `RevokedError` or `ReplacedError`. To use the same setup with asyncio on Python 3.10, add `import asyncio` and replace the `with` block above. Moving route updates and shutdown to worker threads keeps the event loop responsive.

```python
async def tunnel() -> None:
    with Device.tun(ifname) as tun:
        client = Client(config, GrantSource.file(grant))
        try:
            client.start(tun)
            async for event in client.aevents():
                if event.network is not None:
                    await asyncio.to_thread(event.network.apply, ifname)
            await asyncio.to_thread(client.wait)
        finally:
            await asyncio.to_thread(client.close)


asyncio.run(tunnel())
```

[`examples/`](examples) has two complete programs, the same pair as connect-go's and connect-rust's: `tunnel.py` joins a gVPC on a TUN interface, applies each network with `Network.apply` and can run one command through the tunnel, and `probe.py` pings a gVPC address over a packet device on each transport, without privileges. They read the same `MASQUE_*` settings as [`.env.example`](.env.example); [`examples/README.md`](examples/README.md) covers flags, credentials and exit codes.

### The contract in Python

| Contract             | Python                                                                                                                                                                                                                                                                                                                     |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client               | `Client(config, credential)`: `start`, `stop`, `wait`, `run`, `run_async`, `network_changed`, `close`                                                                                                                                                                                                                      |
| States               | `State`, a `str` enum whose values are the contract's names: `"down"`, `"connecting"`, `"up"`, `"fallback"`, `"revoked"`, `"replaced"`, `"incompatible"`                                                                                                                                                                   |
| Events               | `Event(state, network, path, error)`, from `client.events()`, `client.aevents()`, `client.next_event()` or `client.subscribe(handler)`                                                                                                                                                                                     |
| Snapshots            | `client.state`, `client.network`, `client.stats`, from any thread                                                                                                                                                                                                                                                          |
| Network, Path, Stats | Frozen dataclasses, with `ipaddress` types for prefixes and addresses; `network.apply(ifname)` configures an interface                                                                                                                                                                                                     |
| Configuration        | `Config(authority, vpc, endpoint, server_name, root_cas_pem, http, h3_retry, dial_timeout, backoff)`, durations in seconds; `http` is an `HttpMode` (`AUTO`, `H3` or `H2`) or its value (`"auto"`, `"h3"` or `"h2"`)                                                                                                       |
| Credential           | `Credential(token)`: equal when the tokens are; its `repr` hides the token                                                                                                                                                                                                                                                 |
| Credential sources   | `StaticSource`, `FileSource`, `EnvSource`, `GrantSource.file`, `GrantSource.env`, `CallbackSource`; `grant_vpc(path)` reads a grant's VPC                                                                                                                                                                                  |
| Devices              | `Device.tun(name, mtu)`, `Device.from_fd(fd)`, `PacketDevice(on_packet, queue)` with `send(packet)`                                                                                                                                                                                                                        |
| Errors               | One exception class per kind, all `ConnectError`: `CredentialRefusedError`, `RevokedError`, `ReplacedError`, `IncompatibleContractError` (with `supported_versions`), `NetworkChangedError`, `NoAssignmentError`, `ProviderStatusError` (with `http_status`), `InvalidConfigError`; `error.kind` gives the contract's name |
| Logging              | `set_logger(logger, level)` forwards the library's records to `logging`; they never contain credentials                                                                                                                                                                                                                    |
| Contract version     | `contract_version()`, the version the client sends with every request; `sdk_version()` is the library's build                                                                                                                                                                                                              |

The application controls host network configuration. Call `network.apply(ifname)` on a network reported by the client to set the interface's MTU, address, and routes and remove the previous assignment. It needs `CAP_NET_ADMIN` on Linux and raises `UnsupportedError` on other platforms. Call it from a thread that can block, such as the thread consuming `client.events()`.

### Threads and callbacks

- `subscribe` handlers and a `PacketDevice`'s `on_packet` run on library threads. They must return quickly, and must not call `close`, `wait` or `next_event`, which raise `RuntimeError` there.
- `CallbackSource` runs its function on a thread of its own, so it may block. A coroutine function runs on the event loop given as `loop`, or on a new one.
- Waits are made of short slices, so Ctrl-C reaches `run` and `wait`, and cancellation reaches `run_async`.
- `events()` and `next_event()` share one queue per client. A reader that falls behind loses the oldest events, never the newest, and `client.events_missed` counts them. Subscribers have their own delivery and don't take from that queue.
- A device belongs to the caller. A client never closes it; close it after the clients using it have stopped.
- Clients still open at exit are closed before the interpreter shuts down. The library runs its own threads, so a process that forks must create clients only in the child.

## Development

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and [Task](https://taskfile.dev/docs/installation), then run `task` from this directory. Task uses uv to sync the development environment from `uv.lock`. By default, `task lib` builds the library and test provider from the adjacent connect-rust checkout. Set `CONNECT_RUST` to use a checkout elsewhere.

| Task                  | Does                                                                                                |
| --------------------- | --------------------------------------------------------------------------------------------------- |
| `task ci`             | Ruff formatting, lint, strict mypy, and the tox matrix                                               |
| `task test`           | The tests on the current Python, against `libdatum_connect` and connect-rust's `testprovider`        |
| `task test:matrix`    | The tests in isolated tox environments for CPython 3.10 through 3.14                                 |
| `task lint`           | ruff and mypy                                                                                       |
| `task wheel`          | A wheel for this platform that bundles the library                                                  |
| `task example:probe`  | The probe example, with settings from `.env`                                                        |
| `task example:tunnel` | The tunnel example as root, with settings from `.env`; a command after `--` runs through the tunnel |

`task test:matrix` and `task ci` need a development environment on Python 3.11 or later, because tox does; the py310 environment still runs from there. Run `task test:matrix -- -e py311` to select one tox environment. Use `uv python install 3.10 3.11 3.12 3.13 3.14` to install the matrix interpreters if you need them locally. Run `uv lock` after changing dependency requirements and commit the updated lockfile.

Set both `DATUM_CONNECT_LIBRARY` and `DATUM_CONNECT_TESTPROVIDER` to run either test task with prebuilt files from the tested Rust revision. Both tasks require a test provider. CI on Linux also requires a working TUN in an unprivileged user and network namespace. For a direct `pytest` run, set `DATUM_CONNECT_REQUIRE_TESTPROVIDER=1` and `DATUM_CONNECT_REQUIRE_TUN=1` to require those fixtures.

The tests are named by the contract scenarios they exercise through the binding, such as `test_core19_network_change_reconnects`. Scenarios that need provider controls the `testprovider` binary doesn't expose, such as a refused contract version (MASQUE-25), are covered by connect-rust's suite only.

`task wheel` builds a platform-specific wheel in `dist/native/` for the build host. It builds the native library in release mode and includes the third-party notices from the selected connect-rust checkout. CI checks the source distribution, a Python-only wheel for use with an external library, and a Linux x86-64 preview wheel targeting glibc 2.39 or later.

## License

Apache-2.0. See [LICENSE](LICENSE). A wheel built with `task wheel` bundles `libdatum_connect` and connect-rust's `NOTICE`, which lists the third-party crates the library includes and their licenses.
