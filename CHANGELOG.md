# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.34.0](https://github.com/aicers/reproduce/compare/0.33.0...0.34.0) - 2026-12-30

### Fixed

- answer configuration notices before reconnecting ([#1172](https://github.com/aicers/reproduce/pull/1172))

### Other

- [**breaking**] cover new SMB and DCE/RPC export fields ([#1170](https://github.com/aicers/reproduce/pull/1170))

## [0.33.0](https://github.com/aicers/reproduce/compare/0.32.0...0.33.0) - 2026-12-29

### Added

- [**breaking**] require Giganto 0.46.0 and import its new network record columns ([#1166](https://github.com/aicers/reproduce/pull/1166))

## [0.32.0](https://github.com/aicers/reproduce/compare/0.31.0...0.32.0) - 2026-12-26

### Added

- [**breaking**] require Giganto 0.42.0 and import its new network record columns ([#1161](https://github.com/aicers/reproduce/pull/1161))

### Fixed

- raise Giganto QUIC transport limits for ML-DSA-87 handshakes ([#1156](https://github.com/aicers/reproduce/pull/1156))

### Other

- *(deps)* update Cargo.lock ([#1164](https://github.com/aicers/reproduce/pull/1164))
- update shared instruction blocks to 0.7.4 ([#1160](https://github.com/aicers/reproduce/pull/1160))

## [0.31.0](https://github.com/aicers/reproduce/compare/0.30.0...0.31.0) - 2026-12-11

### Added

- [**breaking**] require Giganto 0.40.0 and import structured Dns records and new Dhcp and Radius fields ([#1140](https://github.com/aicers/reproduce/pull/1140))
- [**breaking**] require X25519MLKEM768 over TLS 1.3 for component connections ([#1133](https://github.com/aicers/reproduce/pull/1133))
- [**breaking**] announce protocol 0.54.0 to the Central Manager ([#1123](https://github.com/aicers/reproduce/pull/1123))

### Other

- *(deps)* update Cargo.lock ([#1146](https://github.com/aicers/reproduce/pull/1146))
- *(deps)* update Cargo.lock to clear serde_json advisories ([#1144](https://github.com/aicers/reproduce/pull/1144))
- update shared instruction blocks to 0.7.0 ([#1134](https://github.com/aicers/reproduce/pull/1134))
- make the dropped-stream journal test deterministic ([#1128](https://github.com/aicers/reproduce/pull/1128))
- update shared instruction blocks to 0.6.6 ([#1127](https://github.com/aicers/reproduce/pull/1127))

## [0.30.0](https://github.com/aicers/reproduce/compare/0.29.0...0.30.0) - 2026-11-28

### Added

- [**breaking**] send and import the Http request header fields ([#1115](https://github.com/aicers/reproduce/pull/1115))

### Fixed

- [**breaking**] announce version 0.39.0 so Giganto 0.39.0 accepts the connection ([#1114](https://github.com/aicers/reproduce/pull/1114))

### Other

- *(deps)* update Cargo.lock before the 0.30.0 release ([#1125](https://github.com/aicers/reproduce/pull/1125))
- *(dependabot)* exclude git-tag dependencies from the cooldown ([#1118](https://github.com/aicers/reproduce/pull/1118))
- refresh the apt index before installing packages ([#1120](https://github.com/aicers/reproduce/pull/1120))
- *(deps)* [**breaking**] send Sysmon records in the endpoint-header format with no header ([#1109](https://github.com/aicers/reproduce/pull/1109))

## [0.29.0](https://github.com/aicers/reproduce/compare/0.28.4...0.29.0) - 2026-11-24

### Added

- [**breaking**] send and import Dhcp and Kerberos identification fields ([#1105](https://github.com/aicers/reproduce/pull/1105))

### Other

- *(deps)* update Cargo.lock before the 0.29.0 release ([#1108](https://github.com/aicers/reproduce/pull/1108))

## [0.28.4](https://github.com/aicers/reproduce/compare/0.28.3...0.28.4) - 2026-11-22

### Changed

- reproduce now depends on `jiff` 1 in place of 0.2, and on
  `review-protocol` 0.27. The report, the logs and the timestamps it
  sends to Giganto are unchanged.

## [0.28.3] - 2026-11-14

### Security

- Updated `arrow-data` to 57.3.2, through review-protocol 0.26.0 and
  structured 0.17.0, fixing RUSTSEC-2026-0442, an out-of-bounds read on
  RunEndEncoded arrays. structured 0.17.0 also replaces `statistical`, so the
  unmaintained `rand_os` (RUSTSEC-2025-0124) is no longer built in.

## [0.28.2] - 2026-11-12

### Changed

- Without a saved position, the journal collector now starts reading at the
  start of the current installation on the host, one minute before the birth
  time of `/etc/clumit-security` (or before the current time, if that is
  earlier), instead of at the oldest entry the journal holds. Before, a host
  that was uninstalled and installed again sent the earlier installation's
  lines as the new installation's operational logs. If the birth time cannot be
  read, because the directory is missing or the filesystem does not record
  birth times, the collector logs a warning and starts at the oldest entry as
  before.

## [0.28.1] - 2026-11-08

### Fixed

- The journal collector now also sends the lines of the container named
  `aice-web-next`, the Clumit Security Web application itself, as
  `clumit-security/container/aice-web-next`. Before, it kept only containers
  whose names start with `aice-web-next-` or `clumit-security-`, so the Web
  application's own lines were dropped. As for the other containers, an entry
  is kept only when journald records it as coming from `docker.service`. Lines
  that an existing collector had already passed before this update are not
  sent.

## [0.28.0] - 2026-11-02

### Changed

- On Linux, REproduce no longer links OpenSSL, so neither building nor running
  it needs OpenSSL any more.

### Security

- The Elasticsearch input is disabled: REproduce now refuses to start with
  `input = "elastic"` and ignores an `[elastic]` section. Its client accepted
  any certificate and host name from the Elasticsearch server while sending the
  `elastic_auth` credentials, and the documented examples used an `http://`
  URL, which sent them in clear text. If you used this input, change the
  Elasticsearch credentials it used and remove the `[elastic]` section from
  your configuration. The Sysmon events it sent to Giganto may have been forged
  or altered by anyone able to intercept that connection. CSV files that an
  interrupted run left under its `dump_dir` hold retrieved events and can be
  deleted.

## [0.27.1] - 2026-10-31

### Changed

- REproduce now prefers the hybrid post-quantum key exchange X25519MLKEM768
  on its connections to Giganto and the Central Manager, so they use it
  instead of X25519. A peer that does not support it is still reached with
  X25519, without an extra round trip. Connections to Elasticsearch are
  unchanged.

### Security

- Updated `rustls-webpki` to 0.103.16, fixing RUSTSEC-2026-0382, and
  `webpki-root-certs` to 1.0.11, fixing RUSTSEC-2026-0383.

## [0.27.0] - 2026-10-23

### Added

- Remote mode can run one `journal` collector (`type = "journal"`, Linux only).
  It reads the host's systemd journal through `/usr/bin/journalctl`, from the
  oldest entry at its first start and from its saved journal cursor afterwards,
  and sends the entries of Clumit Security's own units and containers, selected
  only by fields journald sets itself, to Giganto as operational logs. REproduce
  needs read access to the system journal, through group `adm`. Entries keep
  their own times when the host clock steps back, and the collector warns when
  journal entries may have been lost before they were sent.

### Changed

- In remote mode, the `ACK: <timestamp>` line REproduce logs for each Giganto
  acknowledgement is now logged at DEBUG instead of INFO; `Finish ACK` lines
  stay at INFO. Local mode is unchanged.

### Fixed

- A remote-mode log collector whose first seek into its log file fails, as in a
  file whose handle cannot seek for a while, now tries the same file again
  every 3 seconds and logs the problem once, instead of no longer trying to
  read it.
- While a write to Giganto is held up by flow control, a remote-mode log
  collector still learns of the acknowledgements of earlier lines at least
  every 3 seconds, so a rotated-away file whose lines were all acknowledged is
  closed without waiting for the write.
- When the renamed file a remote-mode log collector resumes in disappears just
  before it is opened, the collector now logs a warning naming that file,
  instead of retrying silently.

## [0.26.0] - 2026-10-23

### Added

- Remote mode. Started as `reproduce --cert <CERT> --key <KEY> --ca-certs
  <CA>[,<CA>...] --state-dir <DIR> <server_name>@<ip>:<port>`, REproduce takes
  its configuration from the Central Manager instead of a file and runs 1 to 64
  log collectors over one Giganto connection, each following one log file into
  a Giganto `Log` kind. Collectors follow files as they grow and across rename
  and copy-truncate rotation, send every line at least once by resuming from
  the position Giganto acknowledged, which they save in the state directory,
  and refuse files under the Clumit Security directories and `/proc`.
  `reproduce <CONFIG>` is unchanged.

### Changed

- When its standard output or standard error is connected to the systemd
  journal, REproduce writes each log event as one line that starts with the
  event's syslog priority, so the journal stores warnings and errors at their
  own priority, without REproduce's own timestamp or colour codes and with line
  breaks inside an event written as `\n`. A panic is logged as one error entry,
  and an error that stops REproduce at start-up, such as an invalid
  configuration file or a refused command line, is logged as one error entry
  instead of being printed on standard error. Elsewhere the output is
  unchanged, except that colour codes are written only to a terminal. Logs
  written to `log_path` are unchanged.

### Fixed

- A `SIGHUP` that arrives while a reconnect to Giganto is applying an earlier
  reload is no longer cleared by that reconnect. TLS material rotated after the
  earlier request is now loaded at the next reconnect instead of waiting for
  another `SIGHUP`.

## [0.25.1] - 2026-10-01

### Changed

- `[file].polling_mode` is now ignored with a warning for directory, Elastic,
  and Netflow file inputs. It only affects direct single-file input, so
  unrelated polling settings no longer change termination behavior.

## [0.25.0] - 2026-06-24

### Added

- Set up MkDocs documentation skeleton with bilingual (EN/KO) support,
  shared `aicers/docs-theme` integration, PDF generation script, and
  docs CI workflow.
- Added the REproduce user manual scaffold in both English and Korean,
  including overview, prerequisites, configuration, operations, and
  troubleshooting pages wired into the MkDocs navigation.

### Changed

- Bumped `giganto-client` to `0.28.0` and updated the required Giganto
  server version to 0.28.0.
- Giganto export import now parses RFC3339 datetime columns (such as
  `start_time`) in Giganto 0.28.0 export files, while index-0 record
  timestamps remain in epoch-decimal format.

- Refactored sender-side shutdown handling to bridge the controller's
  `watch::Receiver<bool>` shutdown signal into a shared
  `tokio_util::sync::CancellationToken` used by `GigantoSender`.
- Updated `GigantoSender` shutdown and reconnect handling to track and drain
  ACK receiver tasks explicitly, await the channel-close ACK with a timeout,
  cancel in-flight sender work when shutdown or reconnect is requested, and
  avoid advancing checkpoints when reconnect cancellation leaves a batch
  unsent.

### Fixed

- Aligned stdout logging with file logging: both now default to INFO when
  `RUST_LOG` is unset. `RUST_LOG` continues to override the default in either
  case.
- Fixed directory polling treating checkpoint files created by
  `last_transfer_line_suffix` as input files. Filenames ending with
  `_{last_transfer_line_suffix}` are now skipped during directory scans.

## [0.24.1] - 2026-05-13

### Fixed

- Fixed transfers omitting the raw event kind header when the input file
  contained no records. The header is now emitted at the start of every
  transfer, even when the collector yields nothing, and header retries now
  stop when shutdown is requested. `finish` now skips the channel-close marker
  on streams where no raw event kind header was emitted.

## [0.24.0] - 2026-05-08

### Added

- Handle `SIGHUP` as a reload trigger for the Giganto QUIC client so rotated
  TLS material is applied on the next reconnect without restarting the process.
  `SIGINT` and `SIGTERM` remain termination signals. Reload failures preserve
  the last-known-good connection state and keep reload intent pending for a
  later retry.
- Added support for sysmon files exported from Giganto.
- Added `report_dir` configuration field to specify the directory where
  report files are written. When `report = true`, `report_dir` is required.
- Added `ICMP` protocol support for Giganto import-only events.

### Changed

- Renamed the `export_from_giganto` config key to `import_from_giganto`
  to align with the updated Giganto import terminology. The old key is
  still accepted as a deprecated alias but will be removed in a future
  release; update configuration files to use `import_from_giganto`.
- Bumped `giganto-client` to `0.27.0`, updating `DceRpc` to use
  the new `context` and `request` fields, renaming
  `Kerberos::client_name` to `cname`,
  `Kerberos::service_name` to `sname`, and
  `OpLog::agent_name` to `service_name`, and adding the
  `options` field to `Dhcp` record parsing.
- Bumped `REQUIRED_GIGANTO_VERSION` version to 0.27.0.
- Migrated from `chrono` to `jiff` crate for datetime handling, providing more
  ergonomic APIs and better timezone support.

### Removed

- Removed implicit `/report` directory detection and current-working-directory
  fallback for report output. The report path is now determined solely by the
  `report_dir` configuration field.

### Fixed

- Fixed `ca_certs` to load all certificates from bundled PEM files,
  not just the first one. Files containing multiple CA certificates
  (e.g., root + intermediate) are now fully trusted.
- Separated checkpoint state per file in `dir_polling_mode` so that
  progress in one file no longer affects the checkpoint of another.
- Switched reqwest TLS backend to `native-tls` to avoid rustls provider
  conflicts with the 0.13 defaults and prevent runtime panics.
- Fixed configuration so that the `kind` field is now mandatory; startup fails
  with an error if omitted or empty. This prevents unstructured logs from being
  unintentionally sent when `kind` was missing.
- Fixed `min_bytes` calculation in report output where the first processed
  sample would leave `min_bytes` at 0 instead of the actual value.
- Fixed "Skip Count" byte display in report output to use accumulated
  `skip_bytes` instead of `skip_cnt`.
- Fixed CSV-based collectors (`SysmonCollector`, `ZeekCollector`,
  `GigantoImportCollector`) persisting checkpoint `1` for empty inputs where
  no data row was consumed. The checkpoint now correctly remains at zero.

## [0.23.0] - 2025-11-26

### Added

- Support `RADIUS`, `malformed_dns` protocol for sending giganto logs.

### Changed

- Added session information fields (`orig_pkts`, `resp_pkts`, `orig_l2_bytes`,
  `resp_l2_bytes`, and `duration`) to all raw network event structures for
  machine learning purposes. These fields enable comprehensive session tracking
  and analysis in Semi-supervised and Unsupervised learning engines.
- Removed the `last_time` field from all raw network event structures. The
  combination of `start_time` and `duration` sufficiently represents the event’s
  time range, making `last_time` redundant.
- Updated FTP event structure to support multiple commands per session instead
  of single commands. The FTP struct now uses `Vec<FtpCommand>` to store all
  commands and responses within a single FTP session, enabling comprehensive
  session analysis and better alignment with actual FTP protocol behavior.
- Modified FTP import functionality to parse tuple-formatted commands in
  Giganto export files, supporting the new multi-command structure.
- Updated Zeek FTP log processing to maintain backward compatibility while
  adapting single commands to the new vector-based structure.
- Added `start_time` field to all network raw event structures to enable proper
  session tracking and temporal analysis.
- Consolidated HTTP event fields for better data organization: merged
  `orig_mime_types` and `resp_mime_types` into unified `mime_types` field,
  merged `orig_filenames` and `resp_filenames` into unified `filenames` field,
  and renamed `post_body` field to `body`.

### Fixed

- Enhanced Sysmon event timestamp handling to prevent data loss and duplication
  when events share the same millisecond timestamp. Implemented a deduplication
  mechanism that tracks the previous event timestamp and applies incremental
  offsets to ensure unique timestamps for each event.
- Fixed Zeek log timestamp deduplication to prevent event loss when multiple
  events share the same microsecond timestamp. Added nanosecond-level incremental
  offsets to ensure unique timestamps for each Zeek log event sent to Giganto.
- Fixed HTTP `body` field parsing in Giganto export files to handle empty
  strings and raw string data properly instead of incorrectly treating it as
  comma-separated values.

## [0.22.1] - 2025-06-18

### Changed

- Updated field name from `referrer` to `referer` in HTTP log processing to
  align with HTTP standard specification (RFC 7231) for the Referer header
  field.

## [0.22.0] - 2025-05-23

### Changed

- Moved configuration fields from the nested `Common` struct to the top-level
  `Config` struct and updated related code accordingly.
- Replaced `log_dir` with `log_path` in command line arguments. Now the log file
  path can be specified directly rather than combining a directory and a fixed filename.
- Removed dependency on LOG_FILENAME environment variable by eliminating the
  .cargo/config.toml file.

### Fixed

- Fixed oplog transfer failure caused by checking outdated module names.

### Removed

- Removed `lib.rs`, as the crate no longer exposes a public interface.
- Removed `TryFromCsvRecord` trait since it is no longer used.

## [0.21.2] - 2025-03-14

### Added

- Added a `log_dir` configuration to the common section.
  - If specified, logs will be written to a file named 'data_broker.log' in that
    directory.
  - If not specified, logs will be sent to stdout.
  - In debug mode, logs are always sent to stdout.
  - If `log_dir` is specified in debug mode, logs are sent to both stdout and
    the directory.

### Changed

- Extended report statistics to all log processing functions.

## [0.21.1] - 2025-01-25

### Changed

- Changed default empty value for zeek logs sent to "Datalake" to be the same as
  "Feature Sensor".

## [0.21.0] - 2024-11-25

### Added

- Added `sensor` field to `OpLog`.

### Removed

- Removed the deleted `source` within the `Netflow5`, `Netflow9`, `SecuLog`.

### Changed

- Changed `REQUIRED_GIGANTO_VERSION` to "0.23.0"

## [0.20.1] - 2024-10-22

### Fixed

- Fixed empty value of vector type from `vec![0]` to `Vec::new()` when sending
  Datelake export file.

### Changed

- Changed configuration field names.
  - `root` to `ca_certs` to handle multiple CA certs.
- Renamed `GIGANTO_VERSION` to `REQUIRED_GIGANTO_VERSION`.

## [0.20.0] - 2024-09-25

### Changed

- Updated the version of giganto-client to version 0.20.0. Updating to this
  version results in the following changes.
  - Updated the version of quinn, rustls from 0.10, 0.21 to 0.11, 0.23. With the
    update to this version, the usage of the quinn and rustls crates has
    changed, so code affected by the update has also been modified.
  - Modified parsing code in zeek log and giganto log due to changes in conn,
    http, smtp, ntlm, ssh, tls protocol fields.
  - Support for sending `giganto` log for new protocols. (`Bootp`,`Dhcp`).
  - Changed `GIGANTO_VERSION` to "0.21.0"
- Change to send events in unit of 100 for protocol events.
- Applied code import ordering by `StdExternalCrate`. From now on, all code is
  expected to be formatted using `cargo fmt -- --config group_imports=StdExternalCrate`.

## [0.19.0] - 2024-05-14

### Changed

- Change to read all command line parameters in config toml file.
  - Removes the option to start from a specific line (`-f`), since skip lines
    also allow sending from a specific line.
  - Modify the skip count/send count/last sent line options(`-s`/`-c`/`-r`),
    which only worked with logs, to work with all conditions.
  - Modify it so that folder polling is applied first.
  - Remove the option for output type.(`-o`) The associated functionality is now
    deprecated.
- Changed configuration field names.
  - `roots` to `root` to handle using a single root.
  - `giganto_ingest_addr` to `giganto_ingest_srv_addr`.

## [0.18.0] - 2024-01-25

### Added

- Added function to send sysmon events from elastic search.
  - input: elastic
  - `-E` option needed for elastic search.
  - Added elastic search configuration fields to config file.

### Changed

- Modified netflow event according to giganto-client.
- Modified config file

## [0.17.5] - 2023-11-09

### Added

- Supports Security logs, See details in README.

## [0.17.4] - 2023-10-23

### Added

- Supports `Netflow5`, `Netflow9` pcap.

### Changed

- Modified kerberos event to support giganto-client.

## [0.17.3] - 2023-08-23

### Added

- Added the line number to convert error message.
- Supports sysmon csv log.
  - kind: "process_create", "file_create_time", "network_connect",
    "process_terminate", "image_load", "file_create", "registry_value_set",
    "registry_key_rename", "file_create_stream_hash", "pipe_event", "dns_query",
    "file_delete", "process_tamper", "file_delete_detected"

### Changed

- Replaced `lazy_static` with the new `std::sync::OnceLock`.

## [0.17.2] - 2023-07-11

### Added

- Added a list of supported protocols to `GIGANTO_ZEEK_KINDS`.

### Changed

- Changed the output option's default value to "giganto".
- Changed the input option to required option.

### Removed

- Removed unused confd files.

## [0.17.1] - 2023-07-10

### Added

- Support for sending `giganto` log for new protocols. (`mqtt`).

## [0.17.0] - 2023-07-04

### Added

- Support for sending `giganto` log for new protocols. (`smb`, `nfs`). For
  `nfs`, zeek log does not exist, and for `smb`, the protocol generates multiple
  types of logs (conn.log/kerberos.log/smb_files.log, etc.), So it only supports
  sending Giganto's log files.

## [0.16.0] - 2023-06-27

### Changed

- Support for extended `struct Http`.
  - `orig_filenames: Vec<String>`
  - `orig_mime_types: Vec<String>`
  - `resp_filenames: Vec<String>`
  - `resp_mime_types: Vec<String>`

### Added

- Support for sending `giganto`/`zeek` log for new protocols. (`ldap`, `tls`, `ftp`).
  The structure of `Tls` was defined based on the field values sent by aicer's
  packet extraction program. As a result, many fields will be insufficient when
  transmitted by conventional `zeek log`(ssl.log), and the insufficient fields
  will be filled with the default value("-"/0) and transmitted.

## [0.15.0] - 2023-05-18

### Changed

- Modified to only send giganto-version during handshake process by removing
  `-reproduce` because the agent name is included in the certificate.
- Bump giganto-client, quinn, rustls to latest version.

## [0.14.0] - 2023-03-30

### Added

- Add ctrlc for zeeklog and oplog when the grow option is given.
- Add common field (5-tuple + duration)
- Add additional `-m` options with giganto export file

### Changed

- Change `duration` field name to `last_time`. (Except Session struct)

### Removed

- Dropped Kafka server support.

## [0.13.0] - 2023-01-04

### Added

- Send zeek conn, http, rdp, smtp to giganto with kind option "conn", "http",
  "rdp", "smtp", "ntlm", "kerberos","ssh", "dce_rpc"
- Add zeeklog skip option `-f` option read line from given line number (at least
  1),
- Send operation log to giganto with kind option `"oplog"`

### Changed

- `-g` grow option uses alone; doesn't take true or false no more.

### Deprecated

- Deprecated Kafka server.

## [0.12.0] - 2022-11-02

### Changed

- Send line to line when giganto connected

## [0.11.0] - 2022-10-05

### Added

- Support for x86_64-unknown-linux-musl.
- Support Giganto server.

  - `-o "giganto" -C "tests/config.toml"` to test
  - `-G` option to set giganto server address (default: 127.0.0.1:38370)
  - `-N` option is giganto server name, (default: localhost)
  - `-C` option is certificate path toml file
  - `-k` option to set log kind to giganto, like topic of Kafka

  ```toml
  [certification]
  cert = "tests/cert.pem"
  key = "tests/key.pem"
  roots = ["tests/root.pem"]
  ```

- Protocol version check before send log.
- Added termination logic for one-shot req/resp to giganto.

### Removed

- Dropped support for packets. Run zeek and read its log files instead.
- Dropped Docker support. Instead, instructions to build a portable binary was
  added to README.

## [0.10.0] - 2021-06-11

### Added

- `-V` option to display the version number.

### Changed

- librdkafka is no longer needed.
- An invalid command-line option value is not converted into the default value;
  instead it results in an error.
- No longer requires OpenSSL.

## [0.9.10] - 2020-09-08

### Changed

- "event_id = time(32bit) + serial-number(24bit) + data-origin(8bit)" The "time"
  is current time of system, and "data-origin" is attached also. And "serial-number"
  is rotating from 0 to max 24bit number.

  The value of "event_id" is not continuous because of this.

  If REPRODUCE finishes processing 24bit events within 1 second (ie, before the
  "time" value is changed), the serial number starts from 0 again, so the
  "event_id" that follows is less than the "event_id" of the previous event.

  Patch: the "event_id" created later has a larger value than before, at all time.

## [0.9.9] - 2020-06-17

### Changed

- modify magic code to identify pcap-ng
- modify code to send pcap-ng pcap file
- follow what ClangTidy says. destroy c++11 warnings

## [0.9.8] - 2020-04-29

### Changed

- "event_id" format is changed.
- previous format: event_id(64bit) = datasource id(upper 16bit) +
  sequence number(lower 48bit)
- new format: event_id(64bit) = current system time in seconds(upper 32bit) +
  sequence number (lower 24bit) + datasource id(lowest 8bit)

## [0.9.7] - 2020-04-08

### Added

- Add `-j` option: user can set the initial event_id number. Without this
  option, event_id will be begin at 1 or skip_count+1.
- Add `-v` option: REproduce watches the input directory and sends it when new
  files are found.
- Instead of the name 'report.txt', use the Kafka topic name as the file name.

### Fixed

- The default value of `message.timeout.ms` is set to 5,000 ms, the default
  value of `linger.ms`. This allows to link REproduce against librdkafka>=1.0.

## [0.9.6] - 2019-07-22

### Changed

- (test) For PCAP, this version wil send payload only rather than session +
  payload 2KB. And sessions.txt does not created.
- Produce success messages are displayed in every 100 success, i.e., around
  100MB sent.

## [0.9.5] - 2019-07-12

### Changed

- 'report.txt', 'session.txt' file name changed to `report.txt-YYYYMMDDHHMMSS`
  and `sessions.txt-YYYYMMDDHHMMSS`
- bug fixed: event_id for TCP, UDP, ICMP is still session number. it's fixed to
  send packet number.

## [0.9.4] - 2019-07-10

### Added

- When REproduce send PCAP, it will save session information into
  `/report/sessions.txt` file. If the '/report' directory does not exist,
  REproduce will try to open in the current directory where REproduce is running
  in. The session information is appended at the end of the file. You should
  clear it before REproduce run if you want to get clean data.

## [0.9.3] - 2019-07-08

### Changed

- The event_id for pcap changed to the number of packets read from that PCAP file.
  In previous version event_id was session number.
- `report.txt` file will be created in `/report/` directory if it is exist, like
  `/report/report.txt`. If not, REproduce will try to open in the current
  directory where REproduce is running in. If you want to run REproduce in
  Docker, you should bind the `/report` to see the report file from the host.
- Dockerfile changed to use g++-8

[0.28.3]: https://github.com/aicers/reproduce/compare/0.28.2...0.28.3
[0.28.2]: https://github.com/aicers/reproduce/compare/0.28.1...0.28.2
[0.28.1]: https://github.com/aicers/reproduce/compare/0.28.0...0.28.1
[0.28.0]: https://github.com/aicers/reproduce/compare/0.27.1...0.28.0
[0.27.1]: https://github.com/aicers/reproduce/compare/0.27.0...0.27.1
[0.27.0]: https://github.com/aicers/reproduce/compare/0.26.0...0.27.0
[0.26.0]: https://github.com/aicers/reproduce/compare/0.25.1...0.26.0
[0.25.1]: https://github.com/aicers/reproduce/compare/0.25.0...0.25.1
[0.25.0]: https://github.com/aicers/reproduce/compare/0.24.1...0.25.0
[0.24.1]: https://github.com/aicers/reproduce/compare/0.24.0...0.24.1
[0.24.0]: https://github.com/aicers/reproduce/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/reproduce/compare/0.22.1...0.23.0
[0.22.1]: https://github.com/aicers/reproduce/compare/0.22.0...0.22.1
[0.22.0]: https://github.com/aicers/reproduce/compare/0.21.2...0.22.0
[0.21.2]: https://github.com/aicers/reproduce/compare/0.21.1...0.21.2
[0.21.1]: https://github.com/aicers/reproduce/compare/0.21.0...0.21.1
[0.21.0]: https://github.com/aicers/reproduce/compare/0.20.1...0.21.0
[0.20.1]: https://github.com/aicers/reproduce/compare/0.20.0...0.20.1
[0.20.0]: https://github.com/aicers/reproduce/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/reproduce/compare/0.18.0...0.19.0
[0.18.0]: https://github.com/aicers/reproduce/compare/0.17.5...0.18.0
[0.17.5]: https://github.com/aicers/reproduce/compare/0.17.4...0.17.5
[0.17.4]: https://github.com/aicers/reproduce/compare/0.17.3...0.17.4
[0.17.3]: https://github.com/aicers/reproduce/compare/0.17.2...0.17.3
[0.17.2]: https://github.com/aicers/reproduce/compare/0.17.1...0.17.2
[0.17.1]: https://github.com/aicers/reproduce/compare/0.17.0...0.17.1
[0.17.0]: https://github.com/aicers/reproduce/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/reproduce/compare/0.15.0...0.16.0
[0.15.0]: https://github.com/aicers/reproduce/compare/0.14.0...0.15.0
[0.14.0]: https://github.com/aicers/reproduce/compare/0.13.0...0.14.0
[0.13.0]: https://github.com/aicers/reproduce/compare/0.12.0...0.13.0
[0.12.0]: https://github.com/aicers/reproduce/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/aicers/reproduce/compare/0.10.0...0.11.0
[0.10.0]: https://github.com/aicers/reproduce/compare/0.9.10...0.10.0
[0.9.10]: https://github.com/aicers/reproduce/compare/0.9.9...0.9.10
[0.9.9]: https://github.com/aicers/reproduce/compare/0.9.8...0.9.9
[0.9.8]: https://github.com/aicers/reproduce/compare/0.9.7...0.9.8
[0.9.7]: https://github.com/aicers/reproduce/compare/0.9.6...0.9.7
[0.9.6]: https://github.com/aicers/reproduce/compare/0.9.5...0.9.6
[0.9.5]: https://github.com/aicers/reproduce/compare/0.9.4...0.9.5
[0.9.4]: https://github.com/aicers/reproduce/compare/0.9.3...0.9.4
[0.9.3]: https://github.com/aicers/reproduce/compare/0.9.2...0.9.3
