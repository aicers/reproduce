//! Tests that import the lines `giganto-client` writes for network records.

use std::fmt::{Debug, Display};

use giganto_client::RawEventKind;
use giganto_client::ingest::network::{
    Bootp, CaptureOrigin, Conn, DceRpc, DceRpcContext, Dhcp, Dns, DnsRecordData, DnsResourceRecord,
    Ftp, FtpCommand, FtpLogin, Http, Icmp, Kerberos, Ldap, MalformedDns, Mqtt, Nfs, Ntlm, Radius,
    Rdp, Smb, Smtp, Ssh, Tls,
};
use serde::{Serialize, de::DeserializeOwned};
use tempfile::tempdir;
use tokio::sync::watch;

use super::{GigantoImportResult, TryFromGigantoRecord, tests::stringrecord};
use crate::collector::{Collector, giganto_import::GigantoImportCollector};

/// The time of every record, and how an export writes it.
const RECORD_TIME: i64 = 1_664_549_996_073_650_000;
const RECORD_TIME_COLUMN: &str = "1664549996.073650000";
const START_TIME: i64 = 1_781_240_770_522_174_019;
const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ORIGIN_COLUMNS: [&str; 3] = ["input_port", "channel_vlan", "vlan"];
/// The columns before `commands` in an FTP line.
const FTP_COMMANDS_COLUMN: usize = 15;

/// Builds a record of a kind with ports, given its kind-specific fields.
macro_rules! record {
    ($kind:ident { $($fields:tt)* }) => {
        $kind {
            orig_addr: "192.0.2.10".parse().unwrap(),
            orig_port: 53_000,
            resp_addr: "2001:db8::53".parse().unwrap(),
            resp_port: 445,
            proto: 6,
            start_time: START_TIME,
            duration: 12_345,
            orig_pkts: 1,
            resp_pkts: 2,
            orig_l2_bytes: 80,
            resp_l2_bytes: u64::MAX,
            $($fields)*
        }
    };
}

fn full_origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(100),
        vlan: Some(u16::MAX),
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Writes `record` as a Giganto export line.
fn export_line<T: Display>(record: &T) -> String {
    format!("{RECORD_TIME_COLUMN}\tcollect\t{record}")
}

fn import<T: TryFromGigantoRecord>(line: &str) -> GigantoImportResult<T> {
    T::try_from_giganto_record(&stringrecord(line)).map(|(record, time)| {
        assert_eq!(time, RECORD_TIME);
        record
    })
}

/// Imports a line that must be refused, and returns the whole reason.
fn refusal<T: TryFromGigantoRecord + Debug>(line: &str) -> String {
    match T::try_from_giganto_record(&stringrecord(line)) {
        Ok((record, _)) => panic!("{line:?} was accepted as {record:?}"),
        Err(e) => format!("{e:#}"),
    }
}

/// Returns `line` with column `index` replaced by `value`.
fn with_column(line: &str, index: usize, value: &str) -> String {
    let mut columns: Vec<&str> = line.split('\t').collect();
    columns[index] = value;
    columns.join("\t")
}

/// Returns the first `count` columns of `line`.
fn cut(line: &str, count: usize) -> String {
    line.split('\t').take(count).collect::<Vec<_>>().join("\t")
}

fn assert_round_trip<T>(record: &T)
where
    T: TryFromGigantoRecord + Display + PartialEq + Debug,
{
    assert_eq!(&import::<T>(&export_line(record)).unwrap(), record);
}

/// Refuses the previous export format, including its capture origin columns.
fn assert_previous_format_refused<T>(record: &T, first: usize, added: usize)
where
    T: TryFromGigantoRecord + Display + Debug,
{
    let line = export_line(record);
    let mut columns: Vec<&str> = line.split('\t').collect();
    columns.drain(first..first + added);
    assert!(refusal::<T>(&columns.join("\t")).starts_with("missing "));
}

/// Checks a kind whose lines have `total` columns, the last of which are the
/// columns `new` and the three of `origin`.
///
/// `filled` has every new field filled, and `unknown` has each at its unknown
/// value. `set_origin` replaces the origin of a record.
fn check_kind<T>(
    total: usize,
    new: &[&str],
    filled: &T,
    unknown: &T,
    set_origin: impl Fn(&mut T, CaptureOrigin),
) where
    T: TryFromGigantoRecord + Display + Clone + PartialEq + Debug,
{
    let line = export_line(filled);
    assert_eq!(stringrecord(&line).len(), total);
    assert_round_trip(filled);
    assert_round_trip(unknown);
    // Removing a newly appended column leaves too few columns, even when
    // the old origin columns are still present.
    if !new.is_empty() {
        let mut columns: Vec<&str> = line.split('\t').collect();
        columns.remove(total - 4);
        assert!(refusal::<T>(&columns.join("\t")).starts_with("missing "));
    }

    // Each of the three origin values present and absent.
    for present in 0..8_u8 {
        let mut record = filled.clone();
        let full = full_origin();
        set_origin(
            &mut record,
            CaptureOrigin {
                input_port: if present & 1 == 0 {
                    String::new()
                } else {
                    full.input_port
                },
                channel_vlan: full.channel_vlan.filter(|_| present & 2 != 0),
                vlan: full.vlan.filter(|_| present & 4 != 0),
            },
        );
        assert_round_trip(&record);
    }

    // Columns beyond the expected ones are ignored.
    assert_eq!(&import::<T>(&format!("{line}\textra")).unwrap(), filled);

    // A line that ends early is refused by the column it lacks. With none of
    // the new columns, it is a line in the previous format.
    for count in 1..total {
        let reason = refusal::<T>(&cut(&line, count));
        assert!(reason.starts_with("missing "), "{count}: {reason}");
    }
    let previous = total - new.len() - ORIGIN_COLUMNS.len();
    for (position, missing) in new.iter().chain(&ORIGIN_COLUMNS).enumerate() {
        assert_eq!(
            refusal::<T>(&cut(&line, previous + position)),
            format!("missing {missing}")
        );
        // Also where the last column present was itself cut off.
        let truncated = format!("{}x", cut(&line, previous + position));
        assert_eq!(refusal::<T>(&truncated), format!("missing {missing}"));
    }

    for (index, name) in [(total - 2, "channel_vlan"), (total - 1, "vlan")] {
        for value in ["65536", "-1", "+1", "x", "0x10", "", " 1"] {
            let reason = refusal::<T>(&with_column(&line, index, value));
            assert!(reason.starts_with(&format!("invalid {name}")), "{reason}");
        }
    }
}

/// Asserts that `line` is refused with each of `values` in column `index`,
/// for a reason that names the column.
fn assert_malformed<T: TryFromGigantoRecord + Debug>(
    line: &str,
    index: usize,
    name: &str,
    values: &[&str],
) {
    for value in values {
        let reason = refusal::<T>(&with_column(line, index, value));
        assert!(
            reason.starts_with(&format!("invalid {name}")),
            "{name} {value:?}: {reason}"
        );
    }
}

/// Checks that a valid line after each malformed field still reaches a batch.
async fn assert_import_continues<T>(
    record: &T,
    kind: RawEventKind,
    malformed: &[(usize, &str, &[&str])],
) where
    T: TryFromGigantoRecord
        + Display
        + PartialEq
        + Debug
        + Serialize
        + DeserializeOwned
        + Unpin
        + Send,
{
    let valid = export_line(record);
    let mut lines = Vec::new();
    for &(index, name, values) in malformed {
        for value in values {
            let invalid = with_column(&valid, index, value);
            assert!(refusal::<T>(&invalid).starts_with(&format!("invalid {name}")));
            lines.push(invalid);
            lines.push(valid.clone());
        }
    }
    let expected = lines.len() / 2;
    let dir = tempdir().unwrap();
    let path = dir.path().join("export.tsv");
    std::fs::write(&path, lines.join("\n")).unwrap();
    let reader = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .has_headers(false)
        .flexible(true)
        .from_path(path)
        .unwrap();
    let (_tx, shutdown) = watch::channel(false);
    let mut collector =
        GigantoImportCollector::<T>::new(reader.into_records(), kind, 0, 0, false, false, shutdown);
    let mut received = 0;
    while let Some(batch) = collector.next_batch().await.unwrap() {
        for (time, bytes) in batch.events {
            assert_eq!(time, RECORD_TIME);
            assert_eq!(&bincode::deserialize::<T>(&bytes).unwrap(), record);
            received += 1;
        }
    }
    assert_eq!(received, expected);
    let expected = u64::try_from(expected).unwrap();
    assert_eq!(collector.stats(), (expected, expected));
}

/// Values that are no `bool`, or no integer of the width, in an export.
const NOT_BOOL: [&str; 6] = ["-", "", "TRUE", "1", "T", "tru"];
const NOT_U16: [&str; 6] = ["-", "", "-1", "+1", "x", "65536"];
const NOT_U32: [&str; 6] = ["-", "", "-1", "+1", "x", "4294967296"];
const NOT_U64: [&str; 6] = ["-", "", "-1", "+1", "x", "18446744073709551616"];
const NOT_OPTIONAL_U32: [&str; 5] = ["", "-1", "+1", "x", "4294967296"];

#[test]
fn conn() {
    let filled = record!(Conn {
        conn_state: "SF".to_string(),
        service: "http".to_string(),
        orig_bytes: 10,
        resp_bytes: 20,
        continued: true,
        orig_missed_bytes: u64::MAX,
        resp_missed_bytes: 7,
        origin: full_origin(),
    });
    let unknown = Conn {
        continued: false,
        orig_missed_bytes: 0,
        resp_missed_bytes: 0,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        23,
        &["continued", "orig_missed_bytes", "resp_missed_bytes"],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );

    let line = export_line(&filled);
    assert_malformed::<Conn>(&line, 17, "continued", &NOT_BOOL);
    assert_malformed::<Conn>(&line, 18, "orig_missed_bytes", &NOT_U64);
    assert_malformed::<Conn>(&line, 19, "resp_missed_bytes", &NOT_U64);
}

#[test]
fn dns() {
    let filled = record!(Dns {
        query: "example.com".to_string(),
        trans_id: 4660,
        rtt: 6789,
        qclass: 1,
        qtype: 1,
        rcode: 0,
        aa_flag: true,
        tc_flag: false,
        rd_flag: true,
        ra_flag: true,
        ad_flag: true,
        cd_flag: true,
        answers: vec![DnsResourceRecord {
            name: "example.com".to_string(),
            rtype: 1,
            class: 1,
            ttl: 60,
            data: DnsRecordData::Address("192.0.2.1".parse().unwrap()),
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
        origin: full_origin(),
    });
    let unknown = Dns {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(32, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

#[test]
fn malformed_dns() {
    let filled = record!(MalformedDns {
        trans_id: 1,
        flags: 42,
        question_count: 1,
        answer_count: 1,
        authority_count: 0,
        additional_count: 0,
        query_count: 1,
        resp_count: 1,
        query_bytes: 16,
        resp_bytes: 32,
        query_body: vec![vec![0x65, 0x0a], vec![0x00]],
        resp_body: vec![vec![0xc0, 0x0c]],
        origin: full_origin(),
    });
    let unknown = MalformedDns {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(28, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

fn http(filenames: &[&str], file_sha256: &[&str]) -> Http {
    record!(Http {
        method: "GET".to_string(),
        host: "example.com".to_string(),
        uri: "/index.html".to_string(),
        referer: "ref".to_string(),
        version: "1.1".to_string(),
        user_agent: "agent".to_string(),
        request_len: 1,
        response_len: 2,
        status_code: 200,
        status_msg: "OK".to_string(),
        username: "user".to_string(),
        password: "pass".to_string(),
        cookie: "cookie".to_string(),
        content_encoding: "gzip".to_string(),
        content_type: "text/html".to_string(),
        cache_control: "no-cache".to_string(),
        filenames: strings(filenames),
        mime_types: strings(&["text/html"]),
        body: b"body".to_vec(),
        state: "state".to_string(),
        request_header_names: strings(&["Host", "Accept"]),
        accept: "*/*".to_string(),
        connection: "close".to_string(),
        accept_encoding: "gzip, br".to_string(),
        accept_language: "en".to_string(),
        pragma: "no-cache".to_string(),
        file_sha256: strings(file_sha256),
        omitted_files: u64::MAX,
        origin: full_origin(),
    })
}

#[test]
fn http_columns() {
    let filled = http(&["a.txt"], &[SHA256]);
    assert_previous_format_refused(&filled, 40, 1);
    assert_malformed::<Http>(&export_line(&filled), 40, "omitted_files", &NOT_U64);
    let unknown = Http {
        omitted_files: 0,
        origin: CaptureOrigin::default(),
        ..http(&["a.txt"], &[""])
    };
    check_kind(
        44,
        &["file_sha256", "omitted_files"],
        &filled,
        &unknown,
        |r, origin| {
            r.origin = origin;
        },
    );
}

#[test]
fn http_file_hashes_keep_the_position_of_their_file() {
    let other = "0".repeat(64);
    for (filenames, hashes, column) in [
        (&[][..], &[][..], "-".to_string()),
        (&["a"], &[""], String::new()),
        (&["a", "b"], &["", ""], ",".to_string()),
        (
            &["a", "b", "c"],
            &["", SHA256, &other],
            format!(",{SHA256},{other}"),
        ),
        (
            &["a", "b", "c"],
            &[SHA256, "", &other],
            format!("{SHA256},,{other}"),
        ),
        (
            &["a", "b", "c"],
            &[SHA256, &other, ""],
            format!("{SHA256},{other},"),
        ),
    ] {
        let record = http(filenames, hashes);
        let line = export_line(&record);
        assert_eq!(line.split('\t').nth(39), Some(column.as_str()));
        assert_eq!(import::<Http>(&line).unwrap(), record);
    }
}

#[test]
fn http_file_names_are_not_escaped() {
    // A name with a comma is read as several names, and the line is kept
    // although the hashes no longer match them.
    let line = export_line(&http(&["a,b", "c"], &[SHA256, ""]));
    assert_eq!(
        import::<Http>(&line).unwrap(),
        http(&["a", "b", "c"], &[SHA256, ""])
    );

    // A single file named `-` is read as no file; among others it is kept.
    let line = export_line(&http(&["-"], &[SHA256]));
    assert_eq!(import::<Http>(&line).unwrap(), http(&[], &[SHA256]));
    assert_round_trip(&http(&["-", "a"], &["", SHA256]));

    // The other text columns keep `-`, as does a list other than `filenames`.
    let http = import::<Http>(&with_column(&line, 30, "-")).unwrap();
    assert_eq!(http.mime_types, ["-"]);
    let http = import::<Http>(&with_column(&line, 25, "-")).unwrap();
    assert_eq!(http.cookie, "-");
}

#[test]
fn rdp() {
    let filled = record!(Rdp {
        cookie: "cookie".to_string(),
        origin: full_origin(),
    });
    let unknown = Rdp {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(17, &[], &filled, &unknown, |r, origin| r.origin = origin);

    // The limits of the text form, on a text column every kind has.
    let mut record = filled.clone();
    record.origin.input_port = "-".to_string();
    assert_eq!(
        import::<Rdp>(&export_line(&record)).unwrap().origin,
        CaptureOrigin {
            input_port: String::new(),
            ..full_origin()
        }
    );
    record.origin.input_port = "eth\t0\r\n1".to_string();
    assert_eq!(
        import::<Rdp>(&export_line(&record))
            .unwrap()
            .origin
            .input_port,
        "eth 0  1"
    );
    // The CSV reader's quoting rules still apply to a column that begins
    // with `"`; one that is never closed takes in the columns after it.
    record.origin.input_port = r#""eth0""#.to_string();
    assert_eq!(
        import::<Rdp>(&export_line(&record))
            .unwrap()
            .origin
            .input_port,
        "eth0"
    );
    record.origin.input_port = r#""eth0"#.to_string();
    assert_eq!(
        refusal::<Rdp>(&export_line(&record)),
        "missing channel_vlan"
    );
}

#[test]
fn smtp() {
    let filled = record!(Smtp {
        mailfrom: "a@example.com".to_string(),
        date: "date".to_string(),
        from: "from".to_string(),
        to: "to".to_string(),
        subject: "subject".to_string(),
        agent: "agent".to_string(),
        state: "state".to_string(),
        message_sha256: SHA256.to_string(),
        origin: full_origin(),
    });
    let unknown = Smtp {
        message_sha256: String::new(),
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(24, &["message_sha256"], &filled, &unknown, |r, origin| {
        r.origin = origin;
    });

    let dash = Smtp {
        message_sha256: "-".to_string(),
        state: "-".to_string(),
        ..filled
    };
    let imported = import::<Smtp>(&export_line(&dash)).unwrap();
    assert_eq!(imported.message_sha256, "");
    assert_eq!(imported.state, "-");
}

#[test]
fn ntlm() {
    let filled = record!(Ntlm {
        protocol: "protocol".to_string(),
        username: "user".to_string(),
        hostname: "host".to_string(),
        domainname: "domain".to_string(),
        success: "T".to_string(),
        origin: full_origin(),
    });
    let unknown = Ntlm {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(21, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

#[test]
fn kerberos() {
    let filled = record!(Kerberos {
        client_time: 1,
        server_time: 2,
        error_code: 3,
        client_realm: "realm".to_string(),
        cname_type: 1,
        cname: strings(&["a", "b"]),
        realm: "realm".to_string(),
        sname_type: 1,
        sname: strings(&["c"]),
        msg_type: 11,
        preauth: 2,
        req_etypes: vec![18, -128],
        enc_part_etype: Some(-135),
        ticket_etype: Some(18),
        origin: full_origin(),
    });
    let unknown = Kerberos {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(30, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

#[test]
fn ssh() {
    let filled = record!(Ssh {
        client: "client".to_string(),
        server: "server".to_string(),
        cipher_alg: "cipher".to_string(),
        mac_alg: "mac".to_string(),
        compression_alg: "none".to_string(),
        kex_alg: "kex".to_string(),
        host_key_alg: "key".to_string(),
        hassh_algorithms: "algorithms".to_string(),
        hassh: "hassh".to_string(),
        hassh_server_algorithms: "server algorithms".to_string(),
        hassh_server: "hassh server".to_string(),
        client_shka: "client shka".to_string(),
        server_shka: "server shka".to_string(),
        origin: full_origin(),
    });
    let unknown = Ssh {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(29, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

fn dce_rpc_record() -> DceRpc {
    let context = DceRpcContext {
        id: 1,
        abstract_syntax: u128::MAX,
        abstract_major: 2,
        abstract_minor: 3,
        transfer_syntax: 4,
        transfer_major: 5,
        transfer_minor: 6,
        acceptance: 7,
        reason: 8,
    };
    record!(DceRpc {
        context: vec![context.clone(), context],
        request: strings(&["0:0", "1:7"]),
        omitted_contexts: u64::MAX,
        omitted_requests: u64::MAX,
        pipe: r"\\server\pipe".to_string(),
        session_id: u64::MAX,
        fid: [0xfe; 16],
        server_guid: [0xab; 16],
        origin: full_origin(),
    })
}

#[test]
fn dce_rpc() {
    let filled = dce_rpc_record();
    assert_previous_format_refused(&filled, 15, 6);
    assert_malformed::<DceRpc>(&export_line(&filled), 15, "omitted_contexts", &NOT_U64);
    assert_malformed::<DceRpc>(&export_line(&filled), 16, "omitted_requests", &NOT_U64);
    assert_malformed::<DceRpc>(&export_line(&filled), 18, "session_id", &NOT_U64);
    let unknown = DceRpc {
        omitted_contexts: 0,
        omitted_requests: 0,
        pipe: String::new(),
        session_id: 0,
        fid: [0; 16],
        server_guid: [0; 16],
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        24,
        &[
            "omitted_contexts",
            "omitted_requests",
            "pipe",
            "session_id",
            "fid",
            "server_guid",
        ],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );
}

#[test]
fn dce_rpc_pipe_fields_round_trip() {
    let unknown = DceRpc {
        pipe: String::new(),
        session_id: 0,
        fid: [0; 16],
        server_guid: [0; 16],
        ..dce_rpc_record()
    };
    let cases = [
        unknown.clone(),
        DceRpc {
            pipe: r"\\server\pipe\한글,(name)".to_string(),
            ..dce_rpc_record()
        },
        DceRpc {
            session_id: u64::MAX,
            fid: [u8::MAX; 16],
            server_guid: [u8::MAX; 16],
            ..unknown.clone()
        },
        DceRpc {
            pipe: r"\pipe\이름,(test)".to_string(),
            ..unknown.clone()
        },
        DceRpc {
            session_id: 42,
            ..unknown.clone()
        },
        DceRpc {
            fid: std::array::from_fn(|i| u8::try_from(i).unwrap()),
            ..unknown.clone()
        },
        DceRpc {
            server_guid: [0xab; 16],
            ..unknown
        },
    ];
    for mut record in cases {
        for origin in [full_origin(), CaptureOrigin::default()] {
            record.origin = origin;
            assert_round_trip(&record);
            // Immediately previous exports already had the omitted counts.
            assert_previous_format_refused(&record, 17, 4);
            let line = export_line(&record);
            for count in 1..24 {
                assert!(refusal::<DceRpc>(&cut(&line, count)).starts_with("missing "));
            }
        }
    }
}

#[test]
fn dce_rpc_malformed_pipe_ids_are_refused() {
    let line = export_line(&dce_rpc_record());
    for (index, name) in [(19, "fid"), (20, "server_guid")] {
        assert_malformed::<DceRpc>(
            &line,
            index,
            name,
            &[
                "",
                "-",
                "-1",
                "not a number",
                "0000000000000000000000000000000",
                "000000000000000000000000000000000",
                "0000000000000000000000000000000g",
                "+0000000000000000000000000000000",
                "00000000000000000000000000000한",
            ],
        );
    }
}

#[tokio::test]
async fn dce_rpc_import_continues_after_malformed_pipe_fields() {
    assert_import_continues(
        &dce_rpc_record(),
        RawEventKind::DceRpc,
        &[
            (18, "session_id", &NOT_U64),
            (
                19,
                "fid",
                &["", "-", "-1", "x", "000000000000000000000000000000000"],
            ),
            (
                20,
                "server_guid",
                &["", "-", "-1", "x", "0000000000000000000000000000000g"],
            ),
        ],
    )
    .await;
}

fn ftp_command() -> FtpCommand {
    FtpCommand {
        command: "RETR".to_string(),
        reply_code: "226".to_string(),
        reply_msg: "Transfer complete".to_string(),
        data_passive: true,
        data_orig_addr: "192.0.2.1".parse().unwrap(),
        data_resp_addr: "2001:db8::2".parse().unwrap(),
        data_resp_port: 31_746,
        file: "/pub/file".to_string(),
        file_size: u64::MAX,
        file_id: "file id".to_string(),
        time: START_TIME,
        file_sha256: SHA256.to_string(),
        user: "anonymous".to_string(),
    }
}

fn ftp(commands: Vec<FtpCommand>) -> Ftp {
    record!(Ftp {
        user: "user".to_string(),
        password: "password".to_string(),
        commands,
        part: u32::MAX,
        logins: vec![
            FtpLogin {
                time: START_TIME,
                user: "a%,(b)".to_string(),
                reply_code: "230".to_string()
            },
            FtpLogin {
                time: 0,
                user: String::new(),
                reply_code: String::new()
            }
        ],
        omitted_logins: u64::MAX,
        origin: full_origin(),
    })
}

/// Imports the FTP line with `commands` in its command column.
fn import_ftp_commands(commands: &str) -> GigantoImportResult<Vec<FtpCommand>> {
    let line = with_column(
        &export_line(&ftp(Vec::new())),
        FTP_COMMANDS_COLUMN,
        commands,
    );
    import::<Ftp>(&line).map(|ftp| ftp.commands)
}

#[track_caller]
fn assert_ftp_commands_refused(commands: &str, expected: &str) {
    let reason = format!("{:#}", import_ftp_commands(commands).unwrap_err());
    assert!(reason.starts_with("invalid commands"), "{reason}");
    assert!(reason.contains(expected), "{commands:?}: {reason}");
}

#[test]
fn ftp_columns() {
    let filled = ftp(vec![ftp_command(), ftp_command()]);
    assert_previous_format_refused(&filled, 16, 3);
    assert_malformed::<Ftp>(&export_line(&filled), 16, "part", &NOT_U32);
    assert_malformed::<Ftp>(&export_line(&filled), 18, "omitted_logins", &NOT_U64);
    let unknown = Ftp {
        part: 1,
        logins: Vec::new(),
        omitted_logins: 0,
        origin: CaptureOrigin::default(),
        ..ftp(vec![FtpCommand {
            time: 0,
            file_sha256: String::new(),
            user: String::new(),
            ..ftp_command()
        }])
    };
    check_kind(
        22,
        &["part", "logins", "omitted_logins"],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );
    assert_round_trip(&ftp(Vec::new()));

    // A line in the previous format, whose commands have ten elements.
    let previous = with_column(
        &cut(&export_line(&filled), 16),
        FTP_COMMANDS_COLUMN,
        "(USER,230,User logged in, proceed,false,192.0.2.1,192.0.2.2,20,/,0,1)",
    );
    assert_eq!(refusal::<Ftp>(&previous), "missing part");
}

#[test]
fn ftp_escaped_elements() {
    let values = [
        ",", "(", ")", "%", "),(", "%2C", "%252C", "%25", "%%", "100%", "%2", "%zz", "(a),(b)",
        ")(,%", "한글,%", "--",
    ];
    let mut commands = Vec::new();
    for value in values {
        for command in [
            FtpCommand {
                reply_msg: value.to_string(),
                ..ftp_command()
            },
            FtpCommand {
                file: value.to_string(),
                ..ftp_command()
            },
            FtpCommand {
                user: value.to_string(),
                ..ftp_command()
            },
            FtpCommand {
                reply_msg: value.to_string(),
                file: value.to_string(),
                user: value.to_string(),
                ..ftp_command()
            },
        ] {
            assert_round_trip(&ftp(vec![command.clone()]));
            commands.push(command);
        }
    }
    assert_round_trip(&ftp(commands));
}

#[test]
fn ftp_escapes_are_restored_once() {
    let line = "(A,1,%252C,true,192.0.2.1,192.0.2.2,1,%2528,1,id,\
                1970-01-01T00:00:00+00:00,-,%2525)";
    let commands = import_ftp_commands(line).unwrap();
    assert_eq!(commands[0].reply_msg, "%2C");
    assert_eq!(commands[0].file, "%28");
    assert_eq!(commands[0].user, "%25");
}

/// The elements of a valid FTP command.
const FTP_ELEMENTS: [&str; 13] = [
    "RETR",
    "226",
    "Done",
    "true",
    "192.0.2.1",
    "192.0.2.2",
    "20",
    "/f",
    "1",
    "id",
    "1970-01-01T00:00:00+00:00",
    "-",
    "-",
];

fn ftp_elements_with(index: usize, value: &str) -> String {
    let mut elements = FTP_ELEMENTS;
    elements[index] = value;
    format!("({})", elements.join(","))
}

#[test]
fn ftp_invalid_escape_sequences_are_refused() {
    for index in [2, 7, 12] {
        for value in [
            "%", "a%", "%2", "%25%", "%%25", "%2c", "%20", "%41", "%C2", "%-", "% 25", "a%한",
        ] {
            assert_ftp_commands_refused(
                &ftp_elements_with(index, value),
                "invalid escape sequence",
            );
        }
    }
    // The second command of a list is held to the same rules.
    let list = format!(
        "{},{}",
        ftp_elements_with(0, "A"),
        ftp_elements_with(2, "%2c")
    );
    assert_ftp_commands_refused(&list, "command 2: invalid reply message");
    // The elements that are not escaped keep a `%` as it is.
    let commands = import_ftp_commands(&ftp_elements_with(0, "100%")).unwrap();
    assert_eq!(commands[0].command, "100%");
    let commands = import_ftp_commands(&ftp_elements_with(1, "%25")).unwrap();
    assert_eq!(commands[0].reply_code, "%25");
    let commands = import_ftp_commands(&ftp_elements_with(9, "%2C%")).unwrap();
    assert_eq!(commands[0].file_id, "%2C%");
}

#[test]
fn ftp_malformed_commands_are_refused() {
    let valid = format!("({})", FTP_ELEMENTS.join(","));
    assert_eq!(import_ftp_commands(&valid).unwrap().len(), 1);

    for count in 1..FTP_ELEMENTS.len() {
        let short = format!("({})", FTP_ELEMENTS[..count].join(","));
        assert_ftp_commands_refused(&short, "expected 13 elements");
        assert_ftp_commands_refused(&format!("{valid},{short}"), "command 2: expected 13");
    }
    assert_ftp_commands_refused(&format!("({},x)", FTP_ELEMENTS.join(",")), "got 14");
    assert_ftp_commands_refused("()", "expected 13 elements");
    assert_ftp_commands_refused(&format!("{valid},()"), "command 2: expected 13");

    let bare = FTP_ELEMENTS.join(",");
    for list in [
        "(",
        ")",
        "x",
        &bare,
        &format!("({bare}"),
        &format!("{bare})"),
    ] {
        assert_ftp_commands_refused(list, "not enclosed in parentheses");
    }

    for (index, name, values) in [
        (3, "data passive", &NOT_BOOL[..]),
        (4, "data source address", &["-", "", "192.0.2"]),
        (5, "data response address", &["-", "", "x"]),
        (6, "data response port", &NOT_U16),
        (8, "file size", &NOT_U64),
        (10, "time", &["-", "", "0", "2026-13-01T00:00:00+00:00"]),
    ] {
        for value in values {
            assert_ftp_commands_refused(
                &ftp_elements_with(index, value),
                &format!("invalid {name}"),
            );
        }
    }
}

#[test]
fn ftp_dash_elements() {
    // `-` is kept in the elements that kept it before, also where the
    // original was empty, and is an empty string in the new ones.
    for original in ["-", ""] {
        let command = FtpCommand {
            command: original.to_string(),
            reply_code: original.to_string(),
            reply_msg: original.to_string(),
            file: original.to_string(),
            file_id: original.to_string(),
            file_sha256: original.to_string(),
            user: original.to_string(),
            ..ftp_command()
        };
        let imported = import::<Ftp>(&export_line(&ftp(vec![command]))).unwrap();
        assert_eq!(
            imported.commands,
            [FtpCommand {
                command: "-".to_string(),
                reply_code: "-".to_string(),
                reply_msg: "-".to_string(),
                file: "-".to_string(),
                file_id: "-".to_string(),
                file_sha256: String::new(),
                user: String::new(),
                ..ftp_command()
            }]
        );
    }
}

#[test]
fn ftp_unescaped_elements() {
    let commands = |value: &str| {
        [
            FtpCommand {
                command: value.to_string(),
                ..ftp_command()
            },
            FtpCommand {
                reply_code: value.to_string(),
                ..ftp_command()
            },
            FtpCommand {
                file_id: value.to_string(),
                ..ftp_command()
            },
        ]
    };
    for value in [",", "a,b", "),(", "a),(b"] {
        for command in commands(value) {
            let reason = refusal::<Ftp>(&export_line(&ftp(vec![command.clone(), ftp_command()])));
            assert!(reason.contains("expected 13 elements"), "{reason}");
            refusal::<Ftp>(&export_line(&ftp(vec![command])));
        }
    }
    // One parenthesis is removed at each end, so those of a value are kept.
    for value in ["(", "((a", ")", "a))", "(a)", "%", "%2C"] {
        for command in commands(value) {
            assert_round_trip(&ftp(vec![command.clone()]));
            assert_round_trip(&ftp(vec![command.clone(), ftp_command(), command]));
        }
    }
}

#[test]
fn mqtt() {
    let filled = record!(Mqtt {
        protocol: "MQTT".to_string(),
        version: 5,
        client_id: "client".to_string(),
        connack_reason: 1,
        subscribe: strings(&["a", "b"]),
        suback_reason: vec![1, 2],
        omitted_subscriptions: u64::MAX,
        origin: full_origin(),
    });
    assert_previous_format_refused(&filled, 19, 1);
    assert_malformed::<Mqtt>(&export_line(&filled), 19, "omitted_subscriptions", &NOT_U64);
    let unknown = Mqtt {
        omitted_subscriptions: 0,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        23,
        &["omitted_subscriptions"],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );
}

#[test]
fn ldap() {
    let filled = record!(Ldap {
        message_id: 1,
        version: 3,
        opcode: strings(&["bind", "search"]),
        result: strings(&["success", "success"]),
        diagnostic_message: strings(&["a", "b"]),
        object: strings(&["c", "d"]),
        argument: strings(&["e", "f"]),
        times: vec![START_TIME, 0, -1, 1_000_000_000, i64::MAX, i64::MIN],
        omitted_operations: u64::MAX,
        origin: full_origin(),
    });
    assert_previous_format_refused(&filled, 21, 1);
    assert_malformed::<Ldap>(&export_line(&filled), 21, "omitted_operations", &NOT_U64);
    let unknown = Ldap {
        times: Vec::new(),
        omitted_operations: 0,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        25,
        &["times", "omitted_operations"],
        &filled,
        &unknown,
        |r, origin| {
            r.origin = origin;
        },
    );
    assert_round_trip(&Ldap {
        times: vec![START_TIME],
        ..filled.clone()
    });

    assert_malformed::<Ldap>(
        &export_line(&filled),
        20,
        "times",
        &[
            "",
            "0",
            "1664549996.073650000",
            "2026-06-12T05:06:10",
            "2026-02-30T00:00:00+00:00",
            "9999-01-01T00:00:00+00:00",
            "1970-01-01T00:00:00+00:00,",
            "1970-01-01T00:00:00+00:00,-",
        ],
    );
}

#[test]
fn tls() {
    let filled = record!(Tls {
        server_name: "example.com".to_string(),
        alpn_protocol: "h2".to_string(),
        ja3: "ja3".to_string(),
        version: "TLSv13".to_string(),
        client_cipher_suites: vec![1, 2],
        client_extensions: vec![3],
        cipher: 4,
        extensions: vec![5],
        ja3s: "ja3s".to_string(),
        serial: "serial".to_string(),
        subject_country: "KR".to_string(),
        subject_org_name: "org".to_string(),
        subject_common_name: "cn".to_string(),
        validity_not_before: 1,
        validity_not_after: 2,
        subject_alt_name: "alt".to_string(),
        issuer_country: "KR".to_string(),
        issuer_org_name: "org".to_string(),
        issuer_org_unit_name: "unit".to_string(),
        issuer_common_name: "cn".to_string(),
        last_alert: 10,
        ja4: "t13d1516h2_8daaf6152771_02713d6af862".to_string(),
        origin: full_origin(),
    });
    let unknown = Tls {
        ja4: String::new(),
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(38, &["ja4"], &filled, &unknown, |r, origin| {
        r.origin = origin;
    });

    let dash = Tls {
        ja4: "-".to_string(),
        ..filled
    };
    assert_eq!(import::<Tls>(&export_line(&dash)).unwrap().ja4, "");
}

const SMB_NEW_COLUMNS: [&str; 23] = [
    "dialect",
    "status",
    "session_id",
    "tree_id",
    "user",
    "domain",
    "desired_access",
    "create_disposition",
    "create_action",
    "read_bytes",
    "write_bytes",
    "new_file_name",
    "deleted",
    "encrypted",
    "continued",
    "previous_session_id",
    "server_guid",
    "min_write_offset",
    "set_file_size",
    "rename_replaces",
    "create_options",
    "file_attributes",
    "server_flags",
];

fn smb() -> Smb {
    record!(Smb {
        command: u16::MAX,
        path: r"\\server\share".to_string(),
        service: "A:".to_string(),
        file_name: "file".to_string(),
        file_size: 1,
        resource_type: 2,
        fid: [
            0x00, 0x0f, 0xf0, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xfe
        ],
        create_time: 1,
        access_time: 2,
        write_time: 3,
        change_time: 4,
        dialect: u16::MAX,
        status: u32::MAX,
        session_id: u64::MAX,
        tree_id: u32::MAX,
        user: "user".to_string(),
        domain: "DOMAIN".to_string(),
        desired_access: u32::MAX,
        create_disposition: u32::MAX,
        create_action: u32::MAX,
        read_bytes: u64::MAX,
        write_bytes: u64::MAX,
        new_file_name: "new name".to_string(),
        deleted: true,
        encrypted: true,
        continued: true,
        previous_session_id: u64::MAX,
        server_guid: [0xff; 16],
        min_write_offset: 4096,
        set_file_size: 8192,
        rename_replaces: true,
        create_options: u32::MAX,
        file_attributes: u32::MAX,
        server_flags: u32::MAX,
        origin: full_origin(),
    })
}

#[test]
fn smb_columns() {
    let filled = smb();
    assert_previous_format_refused(&filled, 41, 6);
    assert_malformed::<Smb>(&export_line(&filled), 41, "min_write_offset", &NOT_U64);
    assert_malformed::<Smb>(&export_line(&filled), 42, "set_file_size", &NOT_U64);
    assert_malformed::<Smb>(&export_line(&filled), 43, "rename_replaces", &NOT_BOOL);
    assert_malformed::<Smb>(&export_line(&filled), 44, "create_options", &NOT_U32);
    assert_malformed::<Smb>(&export_line(&filled), 45, "file_attributes", &NOT_U32);
    assert_malformed::<Smb>(&export_line(&filled), 46, "server_flags", &NOT_U32);
    let unknown = Smb {
        command: u16::MAX,
        fid: [0; 16],
        dialect: 0,
        status: u32::MAX,
        session_id: 0,
        tree_id: 0,
        user: String::new(),
        domain: String::new(),
        desired_access: 0,
        create_disposition: 0,
        create_action: u32::MAX,
        read_bytes: 0,
        write_bytes: 0,
        new_file_name: String::new(),
        deleted: false,
        encrypted: false,
        continued: false,
        previous_session_id: 0,
        server_guid: [0; 16],
        min_write_offset: u64::MAX,
        set_file_size: u64::MAX,
        rename_replaces: false,
        create_options: 0,
        file_attributes: 0,
        server_flags: 0,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(50, &SMB_NEW_COLUMNS, &filled, &unknown, |r, origin| {
        r.origin = origin;
    });

    // Each new field on its own, so that no two columns are swapped.
    let unknown_line = export_line(&unknown);
    let guid = "000102030405060708090a0b0c0d0eff";
    for (index, value) in [
        (19, guid),
        (24, "1"),
        (25, "2"),
        (26, "3"),
        (27, "4"),
        (28, "user"),
        (29, "DOMAIN"),
        (30, "5"),
        (31, "6"),
        (32, "7"),
        (33, "8"),
        (34, "9"),
        (35, "new name"),
        (36, "true"),
        (37, "true"),
        (38, "true"),
        (39, "10"),
        (40, guid),
        (41, "41"),
        (42, "42"),
        (43, "true"),
        (44, "44"),
        (45, "45"),
        (46, "46"),
    ] {
        let line = with_column(&unknown_line, index, value);
        assert_eq!(export_line(&import::<Smb>(&line).unwrap()), line);
    }

    // A line in the previous format, whose `fid` is a decimal number.
    let previous = with_column(&cut(&export_line(&filled), 24), 19, "30");
    assert_eq!(refusal::<Smb>(&previous), "missing dialect");

    let dash = Smb {
        user: "-".to_string(),
        domain: "-".to_string(),
        new_file_name: "-".to_string(),
        file_name: "-".to_string(),
        ..filled
    };
    let imported = import::<Smb>(&export_line(&dash)).unwrap();
    assert_eq!(imported.user, "");
    assert_eq!(imported.domain, "");
    assert_eq!(imported.new_file_name, "");
    assert_eq!(imported.file_name, "-");
}

#[test]
fn smb_new_fields_round_trip_with_and_without_origin() {
    let unknown = Smb {
        min_write_offset: u64::MAX,
        set_file_size: u64::MAX,
        rename_replaces: false,
        create_options: 0,
        file_attributes: 0,
        server_flags: 0,
        ..smb()
    };
    let cases = [
        smb(),
        unknown.clone(),
        Smb {
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            ..smb()
        },
        Smb {
            min_write_offset: 41,
            ..unknown.clone()
        },
        Smb {
            set_file_size: 42,
            ..unknown.clone()
        },
        Smb {
            rename_replaces: true,
            ..unknown.clone()
        },
        Smb {
            create_options: 44,
            ..unknown.clone()
        },
        Smb {
            file_attributes: 45,
            ..unknown.clone()
        },
        Smb {
            server_flags: 46,
            ..unknown
        },
    ];
    for mut record in cases {
        for origin in [full_origin(), CaptureOrigin::default()] {
            record.origin = origin;
            assert_round_trip(&record);
            assert_previous_format_refused(&record, 41, 6);
            let line = export_line(&record);
            for count in 1..50 {
                assert!(refusal::<Smb>(&cut(&line, count)).starts_with("missing "));
            }
        }
    }
}

#[tokio::test]
async fn smb_import_continues_after_malformed_new_fields() {
    assert_import_continues(
        &smb(),
        RawEventKind::Smb,
        &[
            (41, "min_write_offset", &NOT_U64),
            (42, "set_file_size", &NOT_U64),
            (43, "rename_replaces", &NOT_BOOL),
            (44, "create_options", &NOT_U32),
            (45, "file_attributes", &NOT_U32),
            (46, "server_flags", &NOT_U32),
        ],
    )
    .await;
}

#[test]
fn smb_malformed_columns_are_refused() {
    let line = export_line(&smb());
    assert_malformed::<Smb>(&line, 13, "command", &["-", "", "-1", "x", "65536"]);
    for (index, name, values) in [
        (24, "dialect", &NOT_U16[..]),
        (25, "status", &NOT_U32),
        (26, "session_id", &NOT_U64),
        (27, "tree_id", &NOT_U32),
        (30, "desired_access", &NOT_U32),
        (31, "create_disposition", &NOT_U32),
        (32, "create_action", &NOT_U32),
        (33, "read_bytes", &NOT_U64),
        (34, "write_bytes", &NOT_U64),
        (36, "deleted", &NOT_BOOL),
        (37, "encrypted", &NOT_BOOL),
        (38, "continued", &NOT_BOOL),
        (39, "previous_session_id", &NOT_U64),
    ] {
        assert_malformed::<Smb>(&line, index, name, values);
    }
    let digits = "0".repeat(29);
    for (index, name) in [(19, "fid"), (40, "server_guid")] {
        assert_malformed::<Smb>(
            &line,
            index,
            name,
            &[
                "-",
                "",
                "30",
                &format!("{digits}00"),
                &format!("{digits}0000"),
                &format!("{digits}00g"),
                &format!("+a{digits}0"),
                &format!("{digits}한"),
                "00000000-0000-0000-0000-000000000000",
            ],
        );
    }
}

#[test]
fn nfs() {
    let filled = record!(Nfs {
        read_files: strings(&["a", "b"]),
        write_files: strings(&["c"]),
        part: u32::MAX,
        origin: full_origin(),
    });
    assert_previous_format_refused(&filled, 15, 1);
    assert_malformed::<Nfs>(&export_line(&filled), 15, "part", &NOT_U32);
    let unknown = Nfs {
        part: 1,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(19, &["part"], &filled, &unknown, |r, origin| {
        r.origin = origin;
    });
}

#[test]
fn bootp() {
    let filled = record!(Bootp {
        op: 1,
        htype: 2,
        hops: 3,
        xid: 4,
        ciaddr: "192.0.2.1".parse().unwrap(),
        yiaddr: "192.0.2.2".parse().unwrap(),
        siaddr: "192.0.2.3".parse().unwrap(),
        giaddr: "192.0.2.4".parse().unwrap(),
        chaddr: vec![0, 1, 2],
        sname: "sname".to_string(),
        file: "file".to_string(),
        origin: full_origin(),
    });
    let unknown = Bootp {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(27, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

#[test]
fn dhcp() {
    let filled = record!(Dhcp {
        msg_type: 1,
        ciaddr: "192.0.2.1".parse().unwrap(),
        yiaddr: "192.0.2.2".parse().unwrap(),
        siaddr: "192.0.2.3".parse().unwrap(),
        giaddr: "192.0.2.4".parse().unwrap(),
        subnet_mask: "255.255.255.0".parse().unwrap(),
        router: vec!["192.0.2.5".parse().unwrap()],
        domain_name_server: vec!["192.0.2.6".parse().unwrap()],
        req_ip_addr: "192.0.2.7".parse().unwrap(),
        lease_time: 1,
        server_id: "192.0.2.8".parse().unwrap(),
        param_req_list: vec![1, 2],
        message: "message".to_string(),
        renewal_time: 2,
        rebinding_time: 3,
        class_id: vec![3],
        client_id_type: 1,
        client_id: vec![4],
        options: vec![(53, vec![5])],
        xid: 6,
        chaddr: vec![7],
        src_mac: Some([0, 1, 2, 3, 4, 255]),
        op: 1,
        htype: 1,
        hops: 0,
        flags: 0x8000,
        sname: "sname".to_string(),
        file: "file".to_string(),
        ip_ttl: Some(64),
        option_codes: vec![53, 1, 254, 53],
        max_msg_size: Some(u16::MAX),
        origin: full_origin(),
    });
    let unknown = Dhcp {
        option_codes: Vec::new(),
        max_msg_size: None,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        47,
        &["option_codes", "max_msg_size"],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );

    let line = export_line(&filled);
    assert_malformed::<Dhcp>(
        &line,
        42,
        "option_codes",
        &[
            "", "256", "-1", "+1", "x", "1,", ",1", "1,,2", "1,-", "1, 2",
        ],
    );
    assert_malformed::<Dhcp>(&line, 43, "max_msg_size", &["", "65536", "-1", "+1", "x"]);
}

#[test]
fn radius() {
    let filled = record!(Radius {
        id: 1,
        code: 2,
        resp_code: 3,
        auth: "auth".to_string(),
        resp_auth: "resp auth".to_string(),
        user_name: b"steve".to_vec(),
        user_passwd: vec![1],
        chap_passwd: Vec::new(),
        nas_ip: "192.0.2.1".parse().unwrap(),
        nas_port: 4,
        state: vec![5],
        nas_id: vec![6],
        nas_port_type: 7,
        message: "message".to_string(),
        acct_status_type: 2,
        framed_ip: "192.0.2.2".parse().unwrap(),
        calling_station_id: vec![8],
        called_station_id: vec![9],
        nas_port_id: vec![10],
        acct_session_id: vec![11],
        acct_session_time: Some(u32::MAX),
        acct_terminate_cause: Some(0),
        framed_ipv6_addrs: vec![
            "2001:db8::1".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap()
        ],
        framed_ipv6_prefixes: vec![
            ("2001:db8::".parse().unwrap(), 64),
            ("::".parse().unwrap(), 0),
            ("2001:db8::1".parse().unwrap(), u8::MAX),
        ],
        framed_interface_id: Some([0x00, 0x0f, 0xf0, 0xff, 1, 2, 3, 0xfe]),
        origin: full_origin(),
    });
    let unknown = Radius {
        acct_session_time: None,
        acct_terminate_cause: None,
        framed_ipv6_addrs: Vec::new(),
        framed_ipv6_prefixes: Vec::new(),
        framed_interface_id: None,
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(
        41,
        &[
            "acct_session_time",
            "acct_terminate_cause",
            "framed_ipv6_addrs",
            "framed_ipv6_prefixes",
            "framed_interface_id",
        ],
        &filled,
        &unknown,
        |r, origin| r.origin = origin,
    );

    let line = export_line(&filled);
    for (index, name, values) in [
        (33, "acct_session_time", &NOT_OPTIONAL_U32[..]),
        (34, "acct_terminate_cause", &NOT_OPTIONAL_U32),
        (
            35,
            "framed_ipv6_addrs",
            &["", "192.0.2.1", "2001:db8::g", "::1,", "::1,-", "::1/64"],
        ),
        (
            36,
            "framed_ipv6_prefixes",
            &[
                "",
                "2001:db8::",
                "2001:db8::/",
                "/64",
                "2001:db8::/256",
                "2001:db8::/-1",
                "2001:db8::/+1",
                "2001:db8::/64/1",
                "192.0.2.0/24",
                "::/0,",
                "::/0,-",
            ],
        ),
        (
            37,
            "framed_interface_id",
            &[
                "",
                "00000000000000",
                "000000000000000",
                "000000000000000000",
                "000000000000000g",
                "+000000000000000",
                "0000:0000:0000:0001",
            ],
        ),
    ] {
        assert_malformed::<Radius>(&line, index, name, values);
    }
}

#[test]
fn icmp() {
    let filled = Icmp {
        orig_addr: "192.0.2.1".parse().unwrap(),
        resp_addr: "192.0.2.2".parse().unwrap(),
        proto: 1,
        start_time: START_TIME,
        duration: 1,
        orig_pkts: 2,
        resp_pkts: 3,
        orig_l2_bytes: 4,
        resp_l2_bytes: 5,
        icmp_type: 8,
        icmp_code: 0,
        id: 6,
        seq_num: 7,
        data_len: 8,
        payload: vec![0x08, 0x00, 0xff],
        origin: full_origin(),
    };
    let unknown = Icmp {
        origin: CaptureOrigin::default(),
        ..filled.clone()
    };
    check_kind(20, &[], &filled, &unknown, |r, origin| r.origin = origin);
}

#[test]
fn ftp_login_text_limits_and_malformed_lists() {
    let mut record = ftp(Vec::new());
    record.logins = vec![FtpLogin {
        time: -1,
        user: "-%2C,()".to_string(),
        reply_code: "code%,()".to_string(),
    }];
    assert_round_trip(&record);
    record.logins[0].user = "-".to_string();
    assert_eq!(
        import::<Ftp>(&export_line(&record)).unwrap().logins[0].user,
        ""
    );
    assert_malformed::<Ftp>(
        &export_line(&record),
        17,
        "logins",
        &[
            "",
            "()",
            "(a,b)",
            "(a,b,c,d)",
            "(bad,user,230)",
            "(1970-01-01T00:00:00.000000000+00:00,bad%XX,230)",
        ],
    );
}
