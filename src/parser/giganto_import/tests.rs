use std::fmt::Debug;
use std::net::IpAddr;

use csv::ReaderBuilder;
use csv::StringRecord;
use giganto_client::ingest::{
    network::{
        Bootp, CaptureOrigin, Conn, DceRpc, Dhcp, Dns, DnsEdns, DnsEdnsOption, DnsRecordData,
        DnsResourceRecord, Ftp, Http, Icmp, Kerberos, Ldap, MalformedDns, Mqtt, Nfs, Ntlm, Radius,
        Rdp, Smb, Smtp, Ssh, Tls,
    },
    sysmon::{
        DnsEvent, FileCreate, FileCreateStreamHash, FileCreationTimeChanged, FileDelete,
        FileDeleteDetected, ImageLoaded, NetworkConnection, PipeEvent, ProcessCreate,
        ProcessTampering, ProcessTerminated, RegistryKeyValueRename, RegistryValueSet,
    },
};

use super::TryFromGigantoRecord;

#[test]
fn giganto_conn() {
    let data = "1669735962.571151000	localhost	fe80::2267:7cff:fef0:cb09	133	ff02::2	134	1	sf	1970-01-01T00:00:00.000000000+00:00	0	-	0	0	1	0	21515	27889	false	0	0	-	-	-";

    let rec = stringrecord(data);

    assert!(Conn::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_conn_rfc3339_start_time() {
    const RFC3339_START_TIME: &str = "2026-06-12T05:06:10.522174019+00:00";
    let data = format!(
        "1669735962.571151000\tlocalhost\tfe80::2267:7cff:fef0:cb09\t133\t\
         ff02::2\t134\t1\tsf\t{RFC3339_START_TIME}\t0\t-\t0\t0\t1\t0\t21515\t27889\t\
         false\t0\t0\t-\t-\t-"
    );
    let rec = stringrecord(&data);

    let (conn, record_time) = Conn::try_from_giganto_record(&rec).unwrap();
    assert_eq!(record_time, 1_669_735_962_571_151_000);
    assert_eq!(conn.start_time, 1_781_240_770_522_174_019);
}

/// An HTTP export line up to and including `state`: the 33 columns that
/// precede the request header columns.
const HTTP_LINE_TO_STATE: &str = "1669773412.241856000	localhost	129.204.40.54	47697	218.144.35.150	80	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	GET	218.144.35.150	/root11.php	-	1.1	Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/68.0.3440.106 Safari/537.36	0	286	302	Found	-	-	-	-	-	-	-	-	10,10,10	-";

#[test]
fn giganto_http() {
    let data = format!("{HTTP_LINE_TO_STATE}\t-\t-\t-\t-\t-\t-\t-\t0\t-\t-\t-");

    let rec = stringrecord(&data);

    let (http, _) = Http::try_from_giganto_record(&rec).unwrap();
    assert_eq!(http.request_header_names, Vec::<String>::new());
    assert_eq!(http.accept, "-");
    assert_eq!(http.connection, "-");
    assert_eq!(http.accept_encoding, "-");
    assert_eq!(http.accept_language, "-");
    assert_eq!(http.pragma, "-");
}

#[test]
fn giganto_http_request_header_columns() {
    let data = format!(
        "{HTTP_LINE_TO_STATE}\tHost,User-Agent,Accept,accept,Cookie,Cookie\t\
         text/html,*/*;q=0.8\tkeep-alive\tgzip, deflate\ten-US,en;q=0.9\tno-cache\t\
         -\t0\t-\t-\t-"
    );

    let rec = stringrecord(&data);

    let (http, _) = Http::try_from_giganto_record(&rec).unwrap();
    assert_eq!(
        http.request_header_names,
        ["Host", "User-Agent", "Accept", "accept", "Cookie", "Cookie"]
    );
    assert_eq!(http.accept, "text/html,*/*;q=0.8");
    assert_eq!(http.connection, "keep-alive");
    assert_eq!(http.accept_encoding, "gzip, deflate");
    assert_eq!(http.accept_language, "en-US,en;q=0.9");
    assert_eq!(http.pragma, "no-cache");
    assert_eq!(http.state, "-");
}

#[test]
fn giganto_http_without_request_header_columns_is_refused() {
    const COLUMNS: [&str; 11] = [
        "request_header_names",
        "accept",
        "connection",
        "accept_encoding",
        "accept_language",
        "pragma",
        "file_sha256",
        "omitted_files",
        "input_port",
        "channel_vlan",
        "vlan",
    ];
    for (present, missing) in COLUMNS.iter().enumerate() {
        let mut line = HTTP_LINE_TO_STATE.to_string();
        for _ in 0..present {
            line.push_str("\t-");
        }
        let err = Http::try_from_giganto_record(&stringrecord(&line)).unwrap_err();
        assert_eq!(err.to_string(), format!("missing {missing}"));
    }
}

#[test]
fn giganto_rdp() {
    let data = "1669775611.098308000	localhost	112.160.137.136	61572	103.153.182.151	3389	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	hello	-	-	-";

    let rec = stringrecord(data);

    assert!(Rdp::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_smtp() {
    let data = "1669136154.131718000	localhost	220.73.219.213	51280	67.195.204.72	25	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	hanjinyea@monami.com	-	-	-	-	-	-	-	-	-	-";

    let rec = stringrecord(data);

    assert!(Smtp::try_from_giganto_record(&rec).is_ok());
}

/// A DNS export line up to and including `ra_flag`: the 23 columns that
/// precede the AD and CD flags and the record sections.
const DNS_LINE_TO_RA_FLAG: &str = "1664549996.073650000	collect	59.18.121.131	28116	211.252.150.11	53	17	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	discoplexa4.pl	30565	0	C_INTERNET	TXT	0	false	false	true	false";

#[test]
fn giganto_dns() {
    let data = format!(
        "{DNS_LINE_TO_RA_FLAG}\ttrue\tfalse\t\
         [{{\"name\":\"example.com\",\"rtype\":1,\"class\":1,\"ttl\":3600,\"data\":{{\"Address\":\"192.0.2.1\"}}}}]\t\
         -\t-\t-\t-\t-\t-"
    );
    let rec = stringrecord(&data);
    assert_eq!(rec.len(), 32);

    let (dns, _) = Dns::try_from_giganto_record(&rec).unwrap();
    assert_eq!(dns.query, "discoplexa4.pl");
    assert_eq!(dns.trans_id, 30565);
    assert_eq!(dns.rtt, 0);
    assert_eq!(dns.qclass, 1);
    assert_eq!(dns.qtype, 16);
    assert_eq!(dns.rcode, 0);
    assert!(!dns.aa_flag);
    assert!(!dns.tc_flag);
    assert!(dns.rd_flag);
    assert!(!dns.ra_flag);
    assert!(dns.ad_flag);
    assert!(!dns.cd_flag);
    assert_eq!(
        dns.answers,
        [DnsResourceRecord {
            name: "example.com".to_string(),
            rtype: 1,
            class: 1,
            ttl: 3600,
            data: DnsRecordData::Address("192.0.2.1".parse().unwrap()),
        }]
    );
    assert_eq!(dns.authorities, []);
    assert_eq!(dns.additionals, []);
    assert_eq!(dns.edns, None);
}

fn dns_record(name: &str, rtype: u16, ttl: u32, data: DnsRecordData) -> DnsResourceRecord {
    DnsResourceRecord {
        name: name.to_string(),
        rtype,
        class: 1,
        ttl,
        data,
    }
}

/// Returns a `Dns` with every field set, its sections covering every
/// `DnsRecordData` variant.
// One struct literal spelling out every field and record.
#[allow(clippy::too_many_lines)]
fn dns_with_sections() -> Dns {
    Dns {
        orig_addr: "192.0.2.10".parse().unwrap(),
        orig_port: 53_000,
        resp_addr: "2001:db8::53".parse().unwrap(),
        resp_port: 53,
        proto: 17,
        start_time: 1_781_240_770_522_174_019,
        duration: 12_345,
        orig_pkts: 1,
        resp_pkts: 2,
        orig_l2_bytes: 80,
        resp_l2_bytes: 512,
        query: "example.com".to_string(),
        trans_id: 4660,
        rtt: 6789,
        qclass: 1,
        qtype: 1,
        rcode: 3,
        aa_flag: true,
        tc_flag: false,
        rd_flag: true,
        ra_flag: true,
        ad_flag: true,
        cd_flag: true,
        answers: vec![
            dns_record(
                "example.com",
                1,
                3600,
                DnsRecordData::Address("192.0.2.1".parse().unwrap()),
            ),
            dns_record(
                "example.com",
                28,
                3600,
                DnsRecordData::Address("2001:db8::1".parse().unwrap()),
            ),
            dns_record(
                "www.example.com",
                5,
                300,
                DnsRecordData::Name("example.com".to_string()),
            ),
            dns_record(
                "example.com",
                15,
                60,
                DnsRecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.com".to_string(),
                },
            ),
            dns_record(
                "_sip._tcp.example.com",
                33,
                60,
                DnsRecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 5060,
                    target: "sip.example.com".to_string(),
                },
            ),
            dns_record(
                "example.com",
                16,
                60,
                DnsRecordData::Txt(vec![b"v=spf1, \"quoted\"\ttab\nline".to_vec(), Vec::new()]),
            ),
            dns_record(
                "odd, \"name\"\there.example.com",
                0,
                0,
                DnsRecordData::Text("a, \"text\"\tvalue".to_string()),
            ),
        ],
        authorities: vec![dns_record(
            "example.com",
            6,
            u32::MAX,
            DnsRecordData::Soa {
                mname: "ns1.example.com".to_string(),
                rname: "hostmaster.example.com".to_string(),
                serial: 2_026_120_901,
                refresh: 7200,
                retry: 3600,
                expire: 1_209_600,
                minimum: 300,
            },
        )],
        additionals: vec![dns_record(
            "ns1.example.com",
            99,
            1,
            DnsRecordData::Raw(vec![0x00, 0x09, 0x0a, 0x22, 0x2c, 0xff]),
        )],
        edns: Some(DnsEdns {
            udp_payload_size: 1232,
            extended_rcode: 1,
            version: 0,
            dnssec_ok: true,
            options: vec![DnsEdnsOption {
                code: 10,
                data: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            }],
        }),
        origin: CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            vlan: Some(4094),
        },
    }
}

/// Writes `dns` as a Giganto export line, the way Giganto writes it.
fn dns_export_line(dns: &Dns) -> String {
    format!("1664549996.073650000\tcollect\t{dns}")
}

#[test]
fn giganto_dns_record_sections() {
    let expected = dns_with_sections();
    let line = dns_export_line(&expected);
    let rec = stringrecord(&line);
    assert_eq!(rec.len(), 32);

    let (dns, time) = Dns::try_from_giganto_record(&rec).unwrap();
    assert_eq!(time, 1_664_549_996_073_650_000);
    assert_eq!(dns, expected);
}

#[test]
fn giganto_dns_escaped_json_values() {
    // TXT bytes `a,"b"<TAB><LF>`, and a `Text` value and an owner name with
    // a comma, a double quote and a tab, which JSON escapes.
    let answers = r#"[{"name":"o,\"w\"\tner","rtype":16,"class":1,"ttl":60,"data":{"Txt":[[97,44,34,98,34,9,10]]}},{"name":"o,\"w\"\tner","rtype":0,"class":1,"ttl":0,"data":{"Text":"t,\"x\"\tt"}}]"#;
    let line = format!("{DNS_LINE_TO_RA_FLAG}\tfalse\tfalse\t{answers}\t-\t-\t-\t-\t-\t-");
    let rec = stringrecord(&line);
    assert_eq!(rec.len(), 32);

    let (dns, _) = Dns::try_from_giganto_record(&rec).unwrap();
    assert_eq!(
        dns.answers,
        [
            dns_record(
                "o,\"w\"\tner",
                16,
                60,
                DnsRecordData::Txt(vec![b"a,\"b\"\t\n".to_vec()])
            ),
            dns_record(
                "o,\"w\"\tner",
                0,
                0,
                DnsRecordData::Text("t,\"x\"\tt".to_string())
            ),
        ]
    );
}

#[test]
fn giganto_dns_dash_columns() {
    let line = format!("{DNS_LINE_TO_RA_FLAG}\tfalse\ttrue\t-\t-\t-\t-\t-\t-\t-");
    let (dns, _) = Dns::try_from_giganto_record(&stringrecord(&line)).unwrap();
    assert!(!dns.ad_flag);
    assert!(dns.cd_flag);
    assert_eq!(dns.answers, []);
    assert_eq!(dns.authorities, []);
    assert_eq!(dns.additionals, []);
    assert_eq!(dns.edns, None);
}

#[test]
fn giganto_dns_malformed_columns_are_refused() {
    let valid_record = r#"{"name":"a","rtype":1,"class":1,"ttl":1,"data":{"Address":"192.0.2.1"}}"#;
    let valid_edns =
        r#"{"udp_payload_size":512,"extended_rcode":0,"version":0,"dnssec_ok":false,"options":[]}"#;
    let valid = [
        "false".to_string(),
        "false".to_string(),
        format!("[{valid_record}]"),
        format!("[{valid_record}]"),
        format!("[{valid_record}]"),
        valid_edns.to_string(),
    ];
    let line = format!("{DNS_LINE_TO_RA_FLAG}\t{}\t-\t-\t-", valid.join("\t"));
    assert!(Dns::try_from_giganto_record(&stringrecord(&line)).is_ok());

    let malformed: [(usize, &str); 16] = [
        (0, "TRUE"),
        (1, "1"),
        (2, "[{\"name\":\"a\""),
        (2, "{\"name\":\"a\"}"),
        (2, "[{\"name\":\"a\",\"rtype\":1,\"class\":1,\"ttl\":1}]"),
        (
            2,
            "[{\"name\":\"a\",\"rtype\":1,\"class\":1,\"ttl\":-1,\"data\":{\"Text\":\"x\"}}]",
        ),
        (
            2,
            "[{\"name\":\"a\",\"rtype\":1,\"class\":1,\"ttl\":1,\"data\":{\"Address\":\"x\"}}]",
        ),
        (
            2,
            "[{\"name\":\"a\",\"rtype\":1,\"class\":1,\"ttl\":1,\"data\":{\"Cname\":\"x\"}}]",
        ),
        (2, "192.0.2.1"),
        (2, ""),
        (3, "[{}]"),
        (4, "[1]"),
        (5, "{\"udp_payload_size\":512}"),
        (
            5,
            "{\"udp_payload_size\":70000,\"extended_rcode\":0,\"version\":0,\"dnssec_ok\":false,\"options\":[]}",
        ),
        (5, "[]"),
        (5, "-1"),
    ];
    for (position, value) in malformed {
        let mut columns = valid.clone();
        columns[position] = value.to_string();
        let line = format!("{DNS_LINE_TO_RA_FLAG}\t{}\t-\t-\t-", columns.join("\t"));
        let rec = stringrecord(&line);
        assert_eq!(rec.len(), 32);
        assert!(
            Dns::try_from_giganto_record(&rec).is_err(),
            "column {position} {value:?} was accepted"
        );
    }
}

#[test]
fn giganto_dns_without_section_columns_is_refused() {
    const COLUMNS: [&str; 9] = [
        "ad_flag",
        "cd_flag",
        "answers",
        "authorities",
        "additionals",
        "edns",
        "input_port",
        "channel_vlan",
        "vlan",
    ];
    for (present, missing) in COLUMNS.iter().enumerate() {
        let mut line = DNS_LINE_TO_RA_FLAG.to_string();
        for _ in 0..present {
            line.push_str("\t-");
        }
        let err = Dns::try_from_giganto_record(&stringrecord(&line)).unwrap_err();
        assert_eq!(err.to_string(), format!("missing {missing}"));
    }

    // An export line of an earlier Giganto: `answer` after `query`, and
    // `ttl` last, 25 columns.
    let legacy = "1664549996.073650000	collect	59.18.121.131	28116	211.252.150.11	53	17	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	discoplexa4.pl	-	30565	0	C_INTERNET	TXT	0	false	false	true	false	0";
    let rec = stringrecord(legacy);
    assert_eq!(rec.len(), 25);
    let err = Dns::try_from_giganto_record(&rec).unwrap_err();
    assert_eq!(err.to_string(), "missing answers");
}

#[test]
fn giganto_malformed_dns() {
    let data = "1761194588.611804000	localhost	127.0.0.1	46378	31.3.245.133	80	17	2025-10-23T04:43:08.611826000+00:00	1	1	2	100	200	1	42	1	1	0	0	1	1	16	32	[[65, 78, 61, 6d, 70, 6c, 65, 2e, 63, 6f, 6d]]	[[c0, c]]	-	-	-";

    let rec = stringrecord(data);

    assert!(MalformedDns::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_ntlm() {
    let data = "1614130258.669753000	localhost	10.200.90.100	59271	192.168.0.111	445	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	-	it	-	-	-	-	-	-";

    let rec = stringrecord(data);

    assert!(Ntlm::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_kerberos() {
    let data = "1562093132.125665000	localhost	89.248.167.131	24067	210.117.142.55	88	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	1970-01-01T00:00:00.000000000+00:00	1970-01-01T00:00:00.000000000+00:00	1	client_realm	1	cname1,cname2	realm	1	sname1,sname2	0	0	-	-	-	-	-	-";

    let rec = stringrecord(data);

    assert!(Kerberos::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_kerberos_rfc3339_datetimes() {
    const RFC3339_START_TIME: &str = "2026-06-12T05:06:10.522174019+00:00";
    const RFC3339_CLIENT_TIME: &str = "2026-06-12T05:06:11.000000000+00:00";
    const RFC3339_SERVER_TIME: &str = "2026-06-12T05:06:12.000000000+00:00";
    let data = format!(
        "1562093132.125665000\tlocalhost\t89.248.167.131\t24067\t210.117.142.55\t\
         88\t0\t{RFC3339_START_TIME}\t0\t1\t0\t21515\t27889\t{RFC3339_CLIENT_TIME}\t\
         {RFC3339_SERVER_TIME}\t1\tclient_realm\t1\tcname1,cname2\trealm\t1\tsname1,sname2\t\
         0\t0\t-\t-\t-\t-\t-\t-"
    );
    let rec = stringrecord(&data);

    let (kerberos, record_time) = Kerberos::try_from_giganto_record(&rec).unwrap();
    assert_eq!(record_time, 1_562_093_132_125_665_000);
    assert_eq!(kerberos.start_time, 1_781_240_770_522_174_019);
    assert_eq!(kerberos.client_time, 1_781_240_771_000_000_000);
    assert_eq!(kerberos.server_time, 1_781_240_772_000_000_000);
}

/// A Kerberos export line up to and including `sname`: the 22 columns that
/// precede the identification columns.
const KERBEROS_LINE_TO_SNAME: &str = "1562093132.125665000\tlocalhost\t89.248.167.131\t24067\t\
    210.117.142.55\t88\t0\t1970-01-01T00:00:00.000000000+00:00\t0\t1\t0\t21515\t27889\t\
    1970-01-01T00:00:00.000000000+00:00\t1970-01-01T00:00:00.000000000+00:00\t1\t\
    client_realm\t1\tcname1,cname2\trealm\t1\tsname1,sname2";

fn kerberos_from_line(line: &str) -> Kerberos {
    Kerberos::try_from_giganto_record(&stringrecord(line))
        .unwrap()
        .0
}

#[test]
fn giganto_kerberos_identification_columns() {
    let unknown = kerberos_from_line(&format!("{KERBEROS_LINE_TO_SNAME}\t0\t0\t-\t-\t-\t-\t-\t-"));
    assert_eq!(unknown.msg_type, 0);
    assert_eq!(unknown.preauth, 0);
    assert_eq!(unknown.req_etypes, [] as [i32; 0]);
    assert_eq!(unknown.enc_part_etype, None);
    assert_eq!(unknown.ticket_etype, None);
    assert_eq!(unknown.sname, vec!["sname1", "sname2"]);
    assert_eq!(unknown.resp_l2_bytes, 27889);

    let filled = format!("{KERBEROS_LINE_TO_SNAME}\t11\t2\t18,-128,23\t-135\t18\t-\t-\t-");
    assert_eq!(stringrecord(&filled).len(), 30);
    assert_eq!(
        kerberos_from_line(&filled),
        Kerberos {
            msg_type: 11,
            preauth: 2,
            req_etypes: vec![18, -128, 23],
            enc_part_etype: Some(-135),
            ticket_etype: Some(18),
            ..unknown.clone()
        }
    );

    let dashes = format!("{KERBEROS_LINE_TO_SNAME}\t12\t0\t-\t-\t-\t-\t-\t-");
    assert_eq!(
        kerberos_from_line(&dashes),
        Kerberos {
            msg_type: 12,
            req_etypes: Vec::new(),
            enc_part_etype: None,
            ticket_etype: None,
            ..unknown.clone()
        }
    );

    let single_negative = format!("{KERBEROS_LINE_TO_SNAME}\t10\t1\t-1\t-\t-2147483648\t-\t-\t-");
    let kerberos = kerberos_from_line(&single_negative);
    assert_eq!(kerberos.req_etypes, vec![-1]);
    assert_eq!(kerberos.enc_part_etype, None);
    assert_eq!(kerberos.ticket_etype, Some(i32::MIN));
}

#[test]
fn giganto_kerberos_without_identification_columns_is_refused() {
    const COLUMNS: [(&str, &str); 8] = [
        ("msg_type", "10"),
        ("preauth", "2"),
        ("req_etypes", "18,17"),
        ("enc_part_etype", "18"),
        ("ticket_etype", "18"),
        ("input_port", "-"),
        ("channel_vlan", "-"),
        ("vlan", "-"),
    ];
    let mut line = KERBEROS_LINE_TO_SNAME.to_string();
    for (missing, value) in COLUMNS {
        let err = Kerberos::try_from_giganto_record(&stringrecord(&line)).unwrap_err();
        assert_eq!(err.to_string(), format!("missing {missing}"));
        line.push('\t');
        line.push_str(value);
    }
    assert!(Kerberos::try_from_giganto_record(&stringrecord(&line)).is_ok());
}

#[test]
fn giganto_kerberos_malformed_identification_columns() {
    for columns in [
        "256\t2\t18\t18\t18",
        "-1\t2\t18\t18\t18",
        "AS-REQ\t2\t18\t18\t18",
        "10\t256\t18\t18\t18",
        "10\tx\t18\t18\t18",
        "10\t2\t18,x\t18\t18",
        "10\t2\t\t18\t18",
        "10\t2\t2147483648\t18\t18",
        "10\t2\t18\t2147483648\t18",
        "10\t2\t18\t-2147483649\t18",
        "10\t2\t18\t\t18",
        "10\t2\t18\t18\tx",
        "10\t2\t18\t18\t18,17",
    ] {
        let line = format!("{KERBEROS_LINE_TO_SNAME}\t{columns}\t-\t-\t-");
        assert!(
            Kerberos::try_from_giganto_record(&stringrecord(&line)).is_err(),
            "malformed identification columns {columns:?} were accepted"
        );
    }
}

#[test]
fn giganto_kerberos_identification_values_outside_known_meanings() {
    let line = format!("{KERBEROS_LINE_TO_SNAME}\t14\t7\t-\t-\t-\t-\t-\t-");
    let kerberos = kerberos_from_line(&line);
    assert_eq!(kerberos.msg_type, 14);
    assert_eq!(kerberos.preauth, 7);
}

#[test]
fn giganto_kerberos_ignores_columns_after_vlan() {
    let line = format!("{KERBEROS_LINE_TO_SNAME}\t13\t0\t-\t17\t23\t-\t-\t-");
    let extra = format!("{line}\textra");
    assert_eq!(kerberos_from_line(&extra), kerberos_from_line(&line));
}

#[test]
fn giganto_ssh() {
    let data = "1562093121.802019000	localhost	114.249.237.38	41260	203.254.132.18	22	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	SSH-2.0-Go	SSH-1.99-Cisco-1.25	aes128-cbc	hmac-sha1	none	diffie-hellman-group1-sha1	ssh-rsa	-	-	-	-	-	-	-	-	-";

    let rec = stringrecord(data);

    assert!(Ssh::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_dce_rpc() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	2021-02-24T01:32:53.991064000+00:00	0	1	0	21515	27889	(0,0883AFE11F5DC91191A408002B14A0FA,3,0,045D888AEB1CC9119FE808002B104860,2,0,0,0),(1,1234567890ABCDEF1234567890ABCDEF,1,2,FEDCBA0987654321FEDCBA0987654321,3,4,5,6)	0:0,1:7	0	0	-	0	00000000000000000000000000000000	00000000000000000000000000000000	-	-	-";

    let rec = stringrecord(data);

    assert!(DceRpc::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_ftp() {
    let data = r"1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	2021-02-24T01:32:53.991064000+00:00	0	1	0	21515	27889	anonymous	ftp@example.com	(EPSV,229,Entering Extended Passive Mode,true,192.168.4.76,196.216.2.24,31746,ftp://192.168.0.7/pub/stats/afrinic/delegated-afrinic-extended-latest.md5,74,226,2021-02-24T01:32:53.991064000+00:00,-,-)	1	-	0	-	-	-";

    let rec = stringrecord(data);

    assert!(Ftp::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_ftp_reply_230() {
    let data = r"1614130373.991064000	localhost	192.168.0.111	21	192.168.0.7	49670	6	2021-02-24T01:32:53.991064000+00:00	0	1	0	21515	27889	csanders	echo	(USER,230,User logged in%2C proceed,false,192.168.0.111,192.168.0.7,20,ftp://192.168.0.7/,0,1614130373991064000,2021-02-24T01:32:53.991064000+00:00,-,-)	1	-	0	-	-	-";

    let rec = stringrecord(data);

    let (ftp, _) = Ftp::try_from_giganto_record(&rec).unwrap();
    assert_eq!(ftp.commands[0].reply_msg, "User logged in, proceed");
}

#[test]
fn giganto_mqtt() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	mqtt	3	my_client_id	10	topic1,topic2	10,10,10	0	-	-	-";

    let rec = stringrecord(data);

    assert!(Mqtt::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_ldap() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	2	3	opcode	result	diagnostic_mgs	object	argument	-	0	-	-	-";

    let rec = stringrecord(data);

    assert!(Ldap::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_tls() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	server_name	alpn_protocol	ja3	version	771,769,770	0,1,2	10	0,1	ja3s	serial	sub_country	sub_org_name	sub_comm_name	2023-11-14T22:13:20.000000000+00:00	2027-01-15T08:00:00.000000000+00:00	sub_alt_name	issuer_country	issuer_org_name	issuer_org_unit_name	issuer_common_name	10	-	-	-	-";

    let rec = stringrecord(data);

    assert!(Tls::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_tls_rfc3339_datetimes() {
    const RFC3339_START_TIME: &str = "2026-06-12T05:06:10.522174019+00:00";
    const RFC3339_NOT_BEFORE: &str = "2025-01-01T00:00:00.000000000+00:00";
    const RFC3339_NOT_AFTER: &str = "2027-01-01T00:00:00.000000000+00:00";
    let data = format!(
        "1614130373.991064000\tlocalhost\t192.168.0.111\t58459\t192.168.0.7\t\
         49670\t0\t{RFC3339_START_TIME}\t0\t1\t0\t21515\t27889\tserver_name\t\
         alpn_protocol\tja3\tversion\t771,769,770\t0,1,2\t10\t0,1\tja3s\tserial\t\
         sub_country\tsub_org_name\tsub_comm_name\t{RFC3339_NOT_BEFORE}\t\
         {RFC3339_NOT_AFTER}\tsub_alt_name\tissuer_country\tissuer_org_name\t\
         issuer_org_unit_name\tissuer_common_name\t10\t\
         -\t-\t-\t-"
    );
    let rec = stringrecord(&data);

    let (tls, record_time) = Tls::try_from_giganto_record(&rec).unwrap();
    assert_eq!(record_time, 1_614_130_373_991_064_000);
    assert_eq!(tls.start_time, 1_781_240_770_522_174_019);
    assert_eq!(tls.validity_not_before, 1_735_689_600_000_000_000);
    assert_eq!(tls.validity_not_after, 1_798_761_600_000_000_000);
}

#[test]
fn giganto_smb() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	0	path	service	file_name	10	20	0000000000000000000000000000001e	10000000	20000000	10000000	20000000	785	0	1	2	-	-	0	0	1	0	0	-	false	false	false	0	00000000000000000000000000000000	18446744073709551615	18446744073709551615	false	0	0	0	-	-	-";

    let rec = stringrecord(data);

    assert!(Smb::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_nfs() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	0	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	-	-	1	-	-	-";

    let rec = stringrecord(data);

    assert!(Nfs::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_bootp() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	0	1	2	3	192.168.4.1	192.168.4.2	192.168.4.3	192.168.4.4	0,1,2	sname	file	-	-	-";

    let rec = stringrecord(data);

    assert!(Bootp::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn giganto_dhcp() {
    let data = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	0	192.168.4.1	192.168.4.2	192.168.4.3	192.168.4.4	192.168.4.5	192.168.4.11,192.168.4.22	192.168.4.33,192.168.4.44	192.168.4.6	1	192.168.4.7	0,1,2	message	1	1	0,1,2	1	0,1,2	53:05,51:00015180	0	-	-	0	0	0	0	-	-	-	-	-	-	-	-";

    let rec = stringrecord(data);

    let (dhcp, _) = Dhcp::try_from_giganto_record(&rec).unwrap();
    assert_eq!(
        dhcp.options,
        vec![(53, vec![0x05]), (51, vec![0x00, 0x01, 0x51, 0x80])]
    );

    // Empty options
    let data_empty = "1614130373.991064000	localhost	192.168.0.111	58459	192.168.0.7	49670	6	1970-01-01T00:00:00.000000000+00:00	0	1	0	21515	27889	0	192.168.4.1	192.168.4.2	192.168.4.3	192.168.4.4	192.168.4.5	192.168.4.11,192.168.4.22	192.168.4.33,192.168.4.44	192.168.4.6	1	192.168.4.7	0,1,2	message	1	1	0,1,2	1	0,1,2	-	0	-	-	0	0	0	0	-	-	-	-	-	-	-	-";
    let rec_empty = stringrecord(data_empty);
    let (dhcp_empty, _) = Dhcp::try_from_giganto_record(&rec_empty).unwrap();
    assert_eq!(dhcp_empty.options, [] as [(u8, std::vec::Vec<u8>); 0]);
}

#[test]
fn giganto_dhcp_invalid_options() {
    let base = "1614130373.991064000\tlocalhost\t192.168.0.111\t58459\t192.168.0.7\t49670\t6\t1970-01-01T00:00:00.000000000+00:00\t0\t1\t0\t21515\t27889\t0\t192.168.4.1\t192.168.4.2\t192.168.4.3\t192.168.4.4\t192.168.4.5\t192.168.4.11,192.168.4.22\t192.168.4.33,192.168.4.44\t192.168.4.6\t1\t192.168.4.7\t0,1,2\tmessage\t1\t1\t0,1,2\t1\t0,1,2\t";
    // The columns after `options`, so that only the options can fail.
    let rest = "\t0\t-\t-\t0\t0\t0\t0\t-\t-\t-\t-\t-\t-\t-\t-";
    assert!(Dhcp::try_from_giganto_record(&stringrecord(&format!("{base}-{rest}"))).is_ok());

    // Missing colon separator
    let rec = stringrecord(&format!("{base}invalid{rest}"));
    assert!(Dhcp::try_from_giganto_record(&rec).is_err());

    // Tag not a valid u8
    let rec = stringrecord(&format!("{base}999:05{rest}"));
    assert!(Dhcp::try_from_giganto_record(&rec).is_err());

    // Odd-length hex value
    let rec = stringrecord(&format!("{base}53:0{rest}"));
    assert!(Dhcp::try_from_giganto_record(&rec).is_err());

    // Invalid hex characters
    let rec = stringrecord(&format!("{base}53:ZZZZ{rest}"));
    assert!(Dhcp::try_from_giganto_record(&rec).is_err());
}

/// A DHCP export line up to and including `options`: the 32 columns that
/// precede the identification columns.
const DHCP_LINE_TO_OPTIONS: &str = "1614130373.991064000\tlocalhost\t192.168.0.111\t58459\t\
    192.168.0.7\t49670\t6\t1970-01-01T00:00:00.000000000+00:00\t0\t1\t0\t21515\t27889\t0\t\
    192.168.4.1\t192.168.4.2\t192.168.4.3\t192.168.4.4\t192.168.4.5\t\
    192.168.4.11,192.168.4.22\t192.168.4.33,192.168.4.44\t192.168.4.6\t1\t192.168.4.7\t\
    0,1,2\tmessage\t1\t1\t0,1,2\t1\t0,1,2\t53:05,51:00015180";

/// The DHCP columns after `options`, each with a value that is not the
/// field's unknown value.
const DHCP_APPENDED_COLUMNS: [(&str, &str); 15] = [
    ("xid", "3735928559"),
    ("chaddr", "0,26,43,60,77,255"),
    ("src_mac", "00:aa:BB:cc:Dd:ef"),
    ("op", "2"),
    ("htype", "1"),
    ("hops", "3"),
    ("flags", "32768"),
    ("sname", "boot server"),
    ("file", "pxelinux.0"),
    ("ip_ttl", "64"),
    ("option_codes", "53,55,53"),
    ("max_msg_size", "1500"),
    ("input_port", "0000:3b:00.0"),
    ("channel_vlan", "100"),
    ("vlan", "200"),
];

fn dhcp_line(appended: &[&str]) -> String {
    let mut line = DHCP_LINE_TO_OPTIONS.to_string();
    for column in appended {
        line.push('\t');
        line.push_str(column);
    }
    line
}

fn dhcp_full_line() -> String {
    dhcp_line(&DHCP_APPENDED_COLUMNS.map(|(_, value)| value))
}

fn dhcp_from_line(line: &str) -> Dhcp {
    Dhcp::try_from_giganto_record(&stringrecord(line))
        .unwrap()
        .0
}

#[test]
fn giganto_dhcp_appended_columns() {
    let line = dhcp_full_line();
    assert_eq!(stringrecord(&line).len(), 47);

    let dhcp = dhcp_from_line(&line);
    assert_eq!(dhcp.message, "message");
    assert_eq!(
        dhcp.options,
        vec![(53, vec![0x05]), (51, vec![0x00, 0x01, 0x51, 0x80])]
    );
    assert_eq!(dhcp.xid, 0xDEAD_BEEF);
    assert_eq!(dhcp.chaddr, [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0xff]);
    assert_eq!(dhcp.src_mac, Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xef]));
    assert_eq!(dhcp.op, 2);
    assert_eq!(dhcp.htype, 1);
    assert_eq!(dhcp.hops, 3);
    assert_eq!(dhcp.flags, 0x8000);
    assert_eq!(dhcp.sname, "boot server");
    assert_eq!(dhcp.file, "pxelinux.0");
    assert_eq!(dhcp.ip_ttl, Some(64));
}

#[test]
fn giganto_dhcp_unknown_appended_values() {
    let line = dhcp_line(&[
        "0", "-", "-", "0", "0", "0", "0", "-", "-", "-", "-", "-", "-", "-", "-",
    ]);
    let dhcp = dhcp_from_line(&line);
    assert_eq!(dhcp.xid, 0);
    assert_eq!(dhcp.chaddr, [] as [u8; 0]);
    assert_eq!(dhcp.src_mac, None);
    assert_eq!(dhcp.op, 0);
    assert_eq!(dhcp.htype, 0);
    assert_eq!(dhcp.hops, 0);
    assert_eq!(dhcp.flags, 0);
    // Read like `Bootp`'s `sname` and `file`, which keep the export's `-`.
    assert_eq!(dhcp.sname, "-");
    assert_eq!(dhcp.file, "-");
    assert_eq!(dhcp.ip_ttl, None);
}

#[test]
fn giganto_dhcp_without_appended_columns_is_refused() {
    let values = DHCP_APPENDED_COLUMNS.map(|(_, value)| value);
    for (present, (missing, _)) in DHCP_APPENDED_COLUMNS.iter().enumerate() {
        let line = dhcp_line(&values[..present]);
        let err = Dhcp::try_from_giganto_record(&stringrecord(&line)).unwrap_err();
        assert_eq!(err.to_string(), format!("missing {missing}"));
    }
}

#[test]
fn giganto_dhcp_malformed_appended_columns() {
    for (position, value) in [
        (0, "4294967296"),
        (0, "-1"),
        (0, "x"),
        (1, "0,256"),
        (1, "0,x"),
        (1, ""),
        (2, ""),
        (2, "00:11:22:33:44"),
        (2, "00:11:22:33:44:55:66"),
        (2, "00:11:22:33:44:55:"),
        (2, "0:11:22:33:44:55"),
        (2, "000:11:22:33:44:55"),
        (2, "+a:11:22:33:44:55"),
        (2, "gg:11:22:33:44:55"),
        (2, "00-11-22-33-44-55"),
        (2, "001122334455"),
        (2, "0,17,34,51,68,85"),
        (3, "256"),
        (3, "-"),
        (4, "-1"),
        (5, "x"),
        (6, "65536"),
        (6, "-"),
        (9, "256"),
        (9, "x"),
        (9, ""),
    ] {
        let mut values = DHCP_APPENDED_COLUMNS.map(|(_, value)| value);
        values[position] = value;
        let line = dhcp_line(&values);
        assert!(
            Dhcp::try_from_giganto_record(&stringrecord(&line)).is_err(),
            "malformed {} {value:?} was accepted",
            DHCP_APPENDED_COLUMNS[position].0
        );
    }
}

#[test]
fn giganto_dhcp_ignores_columns_after_appended() {
    let line = dhcp_full_line();
    let extra = format!("{line}\textra");
    assert_eq!(dhcp_from_line(&extra), dhcp_from_line(&line));
}

/// A RADIUS export line up to and including `message`: the 27 columns that
/// precede the accounting and station columns.
const RADIUS_LINE_TO_MESSAGE: &str = "1756197618.963374000	localhost	127.0.0.1	53031	192.0.2.1	1812	17	2015-08-24T20:22:46.441298000+00:00	0	1	0	21515	27889	103	1	255	40b664dbf5d681b2adbd1769515118c8		115,116,101,118,101	219,198,196,183,88,190,20,240,5,179,135,124,158,47,182,1	-	192.168.0.28	123	-	-	0	";

/// The RADIUS columns after `message`, each with a value that is not the
/// field's unknown value.
const RADIUS_APPENDED_COLUMNS: [(&str, &str); 14] = [
    ("acct_status_type", "3"),
    ("framed_ip", "10.0.0.5"),
    ("calling_station_id", "48,48,45,49,49"),
    ("called_station_id", "65,80,45,49"),
    ("nas_port_id", "0,255"),
    ("acct_session_id", "83,49"),
    ("acct_session_time", "3600"),
    ("acct_terminate_cause", "1"),
    ("framed_ipv6_addrs", "2001:db8::1"),
    ("framed_ipv6_prefixes", "2001:db8::/64"),
    ("framed_interface_id", "0000000000000001"),
    ("input_port", "0000:3b:00.0"),
    ("channel_vlan", "100"),
    ("vlan", "200"),
];

fn radius_line(appended: &[&str]) -> String {
    let mut line = RADIUS_LINE_TO_MESSAGE.to_string();
    for column in appended {
        line.push('\t');
        line.push_str(column);
    }
    line
}

#[test]
fn giganto_radius() {
    let line = radius_line(&RADIUS_APPENDED_COLUMNS.map(|(_, value)| value));
    let rec = stringrecord(&line);
    assert_eq!(rec.len(), 41);

    let (radius, _) = Radius::try_from_giganto_record(&rec).unwrap();
    assert_eq!(radius.user_name, b"steve");
    assert_eq!(radius.nas_port_type, 0);
    assert_eq!(radius.message, "");
    assert_eq!(radius.acct_status_type, 3);
    assert_eq!(radius.framed_ip, "10.0.0.5".parse::<IpAddr>().unwrap());
    assert_eq!(radius.calling_station_id, b"00-11");
    assert_eq!(radius.called_station_id, b"AP-1");
    assert_eq!(radius.nas_port_id, [0, 255]);
    assert_eq!(radius.acct_session_id, b"S1");
}

#[test]
fn giganto_radius_unknown_appended_values() {
    let line = radius_line(&[
        "0", "::", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-",
    ]);
    let (radius, _) = Radius::try_from_giganto_record(&stringrecord(&line)).unwrap();
    assert_eq!(radius.acct_status_type, 0);
    assert_eq!(radius.framed_ip, "::".parse::<IpAddr>().unwrap());
    assert_eq!(radius.calling_station_id, [] as [u8; 0]);
    assert_eq!(radius.called_station_id, [] as [u8; 0]);
    assert_eq!(radius.nas_port_id, [] as [u8; 0]);
    assert_eq!(radius.acct_session_id, [] as [u8; 0]);
}

#[test]
fn giganto_radius_without_appended_columns_is_refused() {
    let values = RADIUS_APPENDED_COLUMNS.map(|(_, value)| value);
    for (present, (missing, _)) in RADIUS_APPENDED_COLUMNS.iter().enumerate() {
        let line = radius_line(&values[..present]);
        let err = Radius::try_from_giganto_record(&stringrecord(&line)).unwrap_err();
        assert_eq!(err.to_string(), format!("missing {missing}"));
    }
}

#[test]
fn giganto_radius_malformed_appended_columns() {
    for (position, value) in [
        (0, "-1"),
        (0, "4294967296"),
        (0, "-"),
        (1, "-"),
        (1, "10.0.0"),
        (2, "256"),
        (3, "x"),
        (4, "1,,2"),
        (5, ""),
    ] {
        let mut values = RADIUS_APPENDED_COLUMNS.map(|(_, value)| value);
        values[position] = value;
        let line = radius_line(&values);
        assert!(
            Radius::try_from_giganto_record(&stringrecord(&line)).is_err(),
            "malformed {} {value:?} was accepted",
            RADIUS_APPENDED_COLUMNS[position].0
        );
    }
}

#[test]
fn giganto_icmp() {
    let data = "1756197618.963374000	localhost	192.168.1.1	192.168.1.2	1	2001-09-09T01:46:40.000000000+00:00	0	1	1	100	100	8	0	1234	1	56	[8, 0, ff, ff]	-	-	-";

    let rec = stringrecord(data);

    assert!(Icmp::try_from_giganto_record(&rec).is_ok());
}

pub(super) fn stringrecord(data: &str) -> StringRecord {
    let rdr = ReaderBuilder::new()
        .delimiter(b'\t')
        .has_headers(false)
        .from_reader(data.as_bytes());

    rdr.into_records().next().unwrap().unwrap()
}

#[test]
fn sysmon_process_create_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{11111111-2222-3333-4444-555555555555}	1234	C:\\Windows\\System32\\cmd.exe	10.0.0.1	Test description	Test product	Test company	cmd.exe	\"C:\\Windows\\System32\\cmd.exe\" /c dir	C:\\Windows\\System32\\	DOMAIN\\User	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	1001	2	High	SHA256=ABCDEF,MD5=123456	{99999999-8888-7777-6666-555555555555}	4321	C:\\Windows\\explorer.exe	explorer.exe /something	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(ProcessCreate::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_create_time_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{11111111-2222-3333-4444-555555555555}	1234	C:\\Windows\\System32\\cmd.exe	C:\\Temp\\file.txt	2023-08-07T23:58:20.000000000+00:00	2023-08-07T23:56:40.000000000+00:00	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(FileCreationTimeChanged::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_create_time_rfc3339_creation_utc_time() {
    const RFC3339_CREATION: &str = "2026-06-12T05:06:10.522174019+00:00";
    const RFC3339_PREVIOUS: &str = "2026-06-12T05:06:09.000000000+00:00";
    let data = format!(
        "1691452807.978000000\tsensor1\tagent-a\tagent-id-1\t\
         {{11111111-2222-3333-4444-555555555555}}\t1234\tC:\\Windows\\System32\\cmd.exe\t\
         C:\\Temp\\file.txt\t{RFC3339_CREATION}\t{RFC3339_PREVIOUS}\tDOMAIN\\User"
    );
    let rec = stringrecord(&data);

    let (event, record_time) = FileCreationTimeChanged::try_from_giganto_record(&rec).unwrap();
    assert_eq!(record_time, 1_691_452_807_978_000_000);
    assert_eq!(event.creation_utc_time, 1_781_240_770_522_174_019);
    assert_eq!(event.previous_creation_utc_time, 1_781_240_769_000_000_000);
}

#[test]
fn sysmon_network_connect_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User	TCP	true	false	192.168.0.10	desktop	51515	-	false	10.0.0.1	server	443	https";
    let rec = stringrecord(data);
    assert!(NetworkConnection::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_process_terminate_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(ProcessTerminated::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_create_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\created.txt	2023-08-07T23:58:20.000000000+00:00	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(FileCreate::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_create_stream_hash_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\created.txt	2023-08-07T23:58:20.000000000+00:00	SHA256=ABCDEF,MD5=123456	contents	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(FileCreateStreamHash::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_dns_query_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	example.com	0	1.1.1.1;8.8.8.8	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(DnsEvent::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_delete_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	DOMAIN\\User	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\deleted.txt	SHA256=ABCDEF,MD5=123456	true	false";
    let rec = stringrecord(data);
    assert!(FileDelete::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_process_tamper_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	OpenProcess	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(ProcessTampering::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_image_load_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Windows\\System32\\kernel32.dll	10.0.0.0	Test description	Test product	Test company	kernel32.dll	SHA256=ABCDEF,MD5=123456	true	Microsoft	Valid	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(ImageLoaded::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_registry_value_set_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	RenameValue	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\reg.exe	HKLM\\Software\\Test	DWORD (0x1)	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(RegistryValueSet::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_registry_key_rename_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	RenameValue	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\reg.exe	HKLM\\Software\\Test	HKLM\\Software\\TestNew	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(RegistryKeyValueRename::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_pipe_event_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	CreatePipe	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	\\\\.\\pipe\\testpipe	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
    let rec = stringrecord(data);
    assert!(PipeEvent::try_from_giganto_record(&rec).is_ok());
}

#[test]
fn sysmon_file_delete_detected_sample() {
    let data = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	DOMAIN\\User	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\deleted.txt	SHA256=ABCDEF,MD5=123456	false";
    let rec = stringrecord(data);
    assert!(FileDeleteDetected::try_from_giganto_record(&rec).is_ok());
}

// Giganto export lines of the 14 Sysmon kinds without the endpoint header
// columns, as in the `sysmon_*_sample` tests above.
const SYSMON_PROCESS_CREATE_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{11111111-2222-3333-4444-555555555555}	1234	C:\\Windows\\System32\\cmd.exe	10.0.0.1	Test description	Test product	Test company	cmd.exe	\"C:\\Windows\\System32\\cmd.exe\" /c dir	C:\\Windows\\System32\\	DOMAIN\\User	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	1001	2	High	SHA256=ABCDEF,MD5=123456	{99999999-8888-7777-6666-555555555555}	4321	C:\\Windows\\explorer.exe	explorer.exe /something	DOMAIN\\User";
const SYSMON_FILE_CREATE_TIME_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{11111111-2222-3333-4444-555555555555}	1234	C:\\Windows\\System32\\cmd.exe	C:\\Temp\\file.txt	2023-08-07T23:58:20.000000000+00:00	2023-08-07T23:56:40.000000000+00:00	DOMAIN\\User";
const SYSMON_NETWORK_CONNECT_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User	TCP	true	false	192.168.0.10	desktop	51515	-	false	10.0.0.1	server	443	https";
const SYSMON_PROCESS_TERMINATE_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
const SYSMON_IMAGE_LOAD_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Windows\\System32\\kernel32.dll	10.0.0.0	Test description	Test product	Test company	kernel32.dll	SHA256=ABCDEF,MD5=123456	true	Microsoft	Valid	DOMAIN\\User";
const SYSMON_FILE_CREATE_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\created.txt	2023-08-07T23:58:20.000000000+00:00	DOMAIN\\User";
const SYSMON_REGISTRY_VALUE_SET_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	RenameValue	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\reg.exe	HKLM\\Software\\Test	DWORD (0x1)	DOMAIN\\User";
const SYSMON_REGISTRY_KEY_RENAME_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	RenameValue	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\reg.exe	HKLM\\Software\\Test	HKLM\\Software\\TestNew	DOMAIN\\User";
const SYSMON_FILE_CREATE_STREAM_HASH_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\created.txt	2023-08-07T23:58:20.000000000+00:00	SHA256=ABCDEF,MD5=123456	contents	DOMAIN\\User";
const SYSMON_PIPE_EVENT_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	CreatePipe	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	\\\\.\\pipe\\testpipe	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
const SYSMON_DNS_QUERY_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	example.com	0	1.1.1.1;8.8.8.8	C:\\Windows\\System32\\svchost.exe	DOMAIN\\User";
const SYSMON_FILE_DELETE_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	DOMAIN\\User	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\deleted.txt	SHA256=ABCDEF,MD5=123456	true	false";
const SYSMON_PROCESS_TAMPER_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	C:\\Windows\\System32\\svchost.exe	OpenProcess	DOMAIN\\User";
const SYSMON_FILE_DELETE_DETECTED_LINE: &str = "1691452807.978000000	sensor1	agent-a	agent-id-1	{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}	4321	DOMAIN\\User	C:\\Windows\\System32\\svchost.exe	C:\\Temp\\deleted.txt	SHA256=ABCDEF,MD5=123456	false";

/// The 15 endpoint header columns giganto-client writes for a record without
/// an endpoint header, each preceded by its tab separator.
const SYSMON_DASH_HEADER: &str = "\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-";

/// The 15 endpoint header columns giganto-client writes for a filled endpoint
/// header, each preceded by its tab separator.
const SYSMON_FILLED_HEADER: &str = concat!(
    "\t0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
    "\tf0e9d8c7-b6a5-4493-8271-605f4e3d2c1b",
    "\t42",
    "\t1970-01-01T00:00:01.000000001+00:00",
    "\t1970-01-01T00:00:02+00:00",
    "\t-15,3,1970-01-01T00:00:01.5+00:00",
    "\thost-01",
    "\t192.0.2.10,2001:db8::1",
    "\t192.0.2.10",
    "\tobserved",
    "\twindows",
    "\t10.0.19045",
    "\textended",
    "\t00ab0fff",
    "\t3",
);

const SYSMON_HEADER_COLUMNS: usize = 15;

/// Imports `line`, and `line` followed by each of `trailing`, and asserts that
/// all of them import to the same record and time and that the record has no
/// endpoint header. Returns the record and time imported from `line`.
fn assert_sysmon_ignores_trailing<T>(
    line: &str,
    trailing: &[&str],
    has_endpoint: impl Fn(&T) -> bool,
) -> (T, i64)
where
    T: TryFromGigantoRecord + PartialEq + Debug,
{
    let expected = T::try_from_giganto_record(&stringrecord(line)).unwrap();
    assert!(!has_endpoint(&expected.0));
    for suffix in trailing {
        let data = format!("{line}{suffix}");
        let imported = T::try_from_giganto_record(&stringrecord(&data)).unwrap();
        assert_eq!(imported, expected, "trailing columns: {suffix:?}");
    }
    expected
}

/// Asserts that a line of a Sysmon kind other than `ProcessCreate` imports
/// the same with the 15 endpoint header columns appended, all `-` or filled.
fn assert_sysmon_ignores_header<T>(line: &str, has_endpoint: impl Fn(&T) -> bool)
where
    T: TryFromGigantoRecord + PartialEq + Debug,
{
    assert_sysmon_ignores_trailing(
        line,
        &[SYSMON_DASH_HEADER, SYSMON_FILLED_HEADER],
        has_endpoint,
    );
}

/// Returns the first `n` filled endpoint header columns, each preceded by its
/// tab separator.
fn sysmon_partial_header(n: usize) -> String {
    // The header starts with a separator, so the first piece is empty.
    let partial = SYSMON_FILLED_HEADER
        .split('\t')
        .take(n + 1)
        .collect::<Vec<_>>()
        .join("\t");
    assert_eq!(partial.matches('\t').count(), n);
    partial
}

#[test]
fn sysmon_header_fixtures_have_expected_column_counts() {
    assert_eq!(
        SYSMON_DASH_HEADER.matches('\t').count(),
        SYSMON_HEADER_COLUMNS
    );
    assert_eq!(
        SYSMON_FILLED_HEADER.matches('\t').count(),
        SYSMON_HEADER_COLUMNS
    );
    // The number of columns the import reads for each kind, counting the
    // leading time and sensor columns.
    for (line, columns) in [
        (SYSMON_PROCESS_CREATE_LINE, 25),
        (SYSMON_FILE_CREATE_TIME_LINE, 11),
        (SYSMON_NETWORK_CONNECT_LINE, 20),
        (SYSMON_PROCESS_TERMINATE_LINE, 8),
        (SYSMON_IMAGE_LOAD_LINE, 18),
        (SYSMON_FILE_CREATE_LINE, 10),
        (SYSMON_REGISTRY_VALUE_SET_LINE, 11),
        (SYSMON_REGISTRY_KEY_RENAME_LINE, 11),
        (SYSMON_FILE_CREATE_STREAM_HASH_LINE, 12),
        (SYSMON_PIPE_EVENT_LINE, 10),
        (SYSMON_DNS_QUERY_LINE, 11),
        (SYSMON_FILE_DELETE_LINE, 12),
        (SYSMON_PROCESS_TAMPER_LINE, 9),
        (SYSMON_FILE_DELETE_DETECTED_LINE, 11),
    ] {
        assert_eq!(stringrecord(line).len(), columns, "{line}");
        let with_header = format!("{line}{SYSMON_FILLED_HEADER}");
        assert_eq!(
            stringrecord(&with_header).len(),
            columns + SYSMON_HEADER_COLUMNS
        );
    }
}

#[test]
fn sysmon_process_create_ignores_header_and_logon_id_full() {
    let dash_with_logon_id_full = format!("{SYSMON_DASH_HEADER}\t-");
    let filled_with_logon_id_full = format!("{SYSMON_FILLED_HEADER}\t4294967297");
    let (event, record_time) = assert_sysmon_ignores_trailing(
        SYSMON_PROCESS_CREATE_LINE,
        &[
            SYSMON_DASH_HEADER,
            SYSMON_FILLED_HEADER,
            &dash_with_logon_id_full,
            &filled_with_logon_id_full,
        ],
        |r: &ProcessCreate| r.endpoint.is_some(),
    );
    assert_eq!(record_time, 1_691_452_807_978_000_000);
    // `logon_id` comes from column 16; `logon_id_full` is never read.
    assert_eq!(event.logon_id, 1001);
    assert_eq!(event.logon_id_full, None);
}

#[test]
fn sysmon_process_create_ignores_partial_or_extra_trailing_columns() {
    let partial = sysmon_partial_header(7);
    let extra = format!("{SYSMON_FILLED_HEADER}\t4294967297\textra");
    let (event, _) = assert_sysmon_ignores_trailing(
        SYSMON_PROCESS_CREATE_LINE,
        &[&partial, &extra],
        |r: &ProcessCreate| r.endpoint.is_some(),
    );
    assert_eq!(event.logon_id_full, None);
}

#[test]
fn sysmon_network_connect_ignores_partial_or_extra_trailing_columns() {
    let partial = sysmon_partial_header(7);
    let extra = format!("{SYSMON_FILLED_HEADER}\textra");
    assert_sysmon_ignores_trailing(
        SYSMON_NETWORK_CONNECT_LINE,
        &[&partial, &extra],
        |r: &NetworkConnection| r.endpoint.is_some(),
    );
}

#[test]
fn sysmon_file_create_time_ignores_header() {
    assert_sysmon_ignores_header(
        SYSMON_FILE_CREATE_TIME_LINE,
        |r: &FileCreationTimeChanged| r.endpoint.is_some(),
    );
}

#[test]
fn sysmon_network_connect_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_NETWORK_CONNECT_LINE, |r: &NetworkConnection| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_process_terminate_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_PROCESS_TERMINATE_LINE, |r: &ProcessTerminated| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_image_load_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_IMAGE_LOAD_LINE, |r: &ImageLoaded| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_file_create_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_FILE_CREATE_LINE, |r: &FileCreate| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_registry_value_set_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_REGISTRY_VALUE_SET_LINE, |r: &RegistryValueSet| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_registry_key_rename_ignores_header() {
    assert_sysmon_ignores_header(
        SYSMON_REGISTRY_KEY_RENAME_LINE,
        |r: &RegistryKeyValueRename| r.endpoint.is_some(),
    );
}

#[test]
fn sysmon_file_create_stream_hash_ignores_header() {
    assert_sysmon_ignores_header(
        SYSMON_FILE_CREATE_STREAM_HASH_LINE,
        |r: &FileCreateStreamHash| r.endpoint.is_some(),
    );
}

#[test]
fn sysmon_pipe_event_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_PIPE_EVENT_LINE, |r: &PipeEvent| r.endpoint.is_some());
}

#[test]
fn sysmon_dns_query_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_DNS_QUERY_LINE, |r: &DnsEvent| r.endpoint.is_some());
}

#[test]
fn sysmon_file_delete_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_FILE_DELETE_LINE, |r: &FileDelete| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_process_tamper_ignores_header() {
    assert_sysmon_ignores_header(SYSMON_PROCESS_TAMPER_LINE, |r: &ProcessTampering| {
        r.endpoint.is_some()
    });
}

#[test]
fn sysmon_file_delete_detected_ignores_header() {
    assert_sysmon_ignores_header(
        SYSMON_FILE_DELETE_DETECTED_LINE,
        |r: &FileDeleteDetected| r.endpoint.is_some(),
    );
}
