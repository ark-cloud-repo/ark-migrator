# ark-migrator

Zero-downtime VM, network, and storage migration engine for Ark Cloud OS.

## Workspace Crates

- `migrator-core`: Deterministic migration state machine, disk extent tracking, atomic JSON checkpoint store, and SHA-256 verification helpers.
- `nbd-streamer`: Bounded-backpressure async chunked block streamer (`BlockSource` / `BlockSink`), sparse zero-block skipping, NBD endpoint/frame descriptors, and `tokio::fs` file backend.
- `providers`: Source hypervisor & cloud translators:
  - `vmware`: vCenter inventory, CBT `ChangedDiskArea` parser, `nbdkit vddk` command builder.
  - `openstack`: 1:1 Neutron -> Ark `TransactionRequest` / `TransactionOperation` JSON translator and Cinder NBD vs shared-Ceph zero-copy RBD clone detector.
  - `proxmox`: `/api2/json` VM config parser and QEMU `drive-mirror` NBD migration planner.
- `virt-v2v-injector`: `virt-v2v-in-place` / VirtIO driver injection planner and pre-cutover MAC/IP `IdentityPreserver`.
- `migrator-cli`: `ark-migrator` CLI (`plan`, `translate-openstack`, `stream-disk`, `serve`) and `axum` REST control server (`:8090`).

## Build & Test

```bash
cargo build --workspace
cargo test --workspace
```

## HTTP Endpoints (`ark-migrator serve`)

- `GET /healthz`
- `POST /api/v1/migrations`
- `GET /api/v1/migrations`
- `GET /api/v1/migrations/:id`
- `POST /api/v1/migrations/:id/rollback`
