## Bug Fixes

### Packaging

- Stop the KMS stalling for about 30 s under load (about 1 700 creates/s) on hosts whose console is a slow serial port
  (for example EC2 `ttyS0` at 115 200 baud). `pkg/cosmian_kms.service` and `pkg/kubernetes_kms_plugin.service` used
  `StandardOutput=journal+console`; journald blocked on the console and stopped draining the service stdout, which
  blocked the synchronous stdout log layer. They now set `StandardOutput=journal` and `StandardError=journal`, so the
  service logs no longer reach the serial console (read them with `journalctl -u cosmian_kms`). On an already installed
  `.deb`/`.rpm`, apply the same change with a systemd drop-in.

### Logging

- Log the creation of each object (`Create`, `CreateKeyPair`) at `debug` instead of `info`; the audit trail already
  records the operation. Set `RUST_LOG=cosmian_kms_server=debug` to get the lines back.

### Known limitation

- The stdout layer of `cosmian_logger` is still synchronous. It is an external crate (0.8.1) and cannot be changed from
  this repository; making it non-blocking with `tracing_appender::non_blocking` (lossy or not, to be decided) must be
  done in `cosmian_logger` and picked up here afterwards.

---

Closes #1757
