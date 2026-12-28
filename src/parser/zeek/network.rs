use std::net::IpAddr;

use anyhow::Context;
use giganto_client::ingest::network::{
    CaptureOrigin, Conn, DceRpc, Dns, DnsRecordData, DnsResourceRecord, Ftp, FtpCommand, Http,
    Kerberos, Ldap, Ntlm, Rdp, Smtp, Ssh, Tls,
};
use num_traits::ToPrimitive;

use super::{
    PROTO_ICMP, PROTO_TCP, PROTO_UDP, TryFromZeekRecord, ZeekResult, parse_zeek_timestamp_ns,
};

type Result<T> = ZeekResult<T>;

/// The value Zeek writes for an unset field.
const ZEEK_UNSET_FIELD: &str = "-";
/// The value Zeek writes for an empty set or vector.
const ZEEK_EMPTY_FIELD: &str = "(empty)";

macro_rules! zeek_error {
    ($($arg:tt)*) => {
        super::ZeekError::from(::anyhow::anyhow!($($arg)*))
    };
}

impl TryFromZeekRecord for Conn {
    #[allow(clippy::too_many_lines)]
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            match proto {
                "tcp" => PROTO_TCP,
                "udp" => PROTO_UDP,
                "icmp" => PROTO_ICMP,
                _ => 0,
            }
        } else {
            return Err(zeek_error!("missing protocol"));
        };
        let service = if let Some(service) = rec.get(7) {
            service.to_string()
        } else {
            return Err(zeek_error!("missing service"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            if duration.eq("-") {
                0
            } else {
                ((duration.parse::<f64>().context("invalid duration")? * 1_000_000_000.0).round())
                    .to_i64()
                    .ok_or_else(|| zeek_error!("duration nanoseconds overflow"))?
            }
        } else {
            return Err(zeek_error!("missing duration"));
        };
        let orig_bytes = if let Some(orig_bytes) = rec.get(9) {
            if orig_bytes.eq("-") {
                0
            } else {
                orig_bytes.parse::<u64>().context("invalid source bytes")?
            }
        } else {
            return Err(zeek_error!("missing source bytes"));
        };
        let resp_bytes = if let Some(resp_bytes) = rec.get(10) {
            if resp_bytes.eq("-") {
                0
            } else {
                resp_bytes
                    .parse::<u64>()
                    .context("invalid destination bytes")?
            }
        } else {
            return Err(zeek_error!("missing destination bytes"));
        };
        let conn_state = if let Some(conn_state) = rec.get(11) {
            conn_state.to_string()
        } else {
            return Err(zeek_error!("missing conn_state"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(16) {
            if orig_pkts.eq("-") {
                0
            } else {
                orig_pkts.parse::<u64>().context("invalid source packets")?
            }
        } else {
            return Err(zeek_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(18) {
            if resp_pkts.eq("-") {
                0
            } else {
                resp_pkts
                    .parse::<u64>()
                    .context("invalid destination packets")?
            }
        } else {
            return Err(zeek_error!("missing destination packets"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time: time,
                conn_state,
                duration,
                service,
                orig_bytes,
                resp_bytes,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                continued: false,
                orig_missed_bytes: 0,
                resp_missed_bytes: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for Dns {
    // Network event records intentionally mirror Zeek field names, and their
    // integer widths match the upstream protocol schema rather than idealized
    // local naming and casting preferences.
    #[allow(
        clippy::similar_names,
        clippy::cast_possible_truncation,
        clippy::too_many_lines
    )]
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            match proto {
                "tcp" => PROTO_TCP,
                "udp" => PROTO_UDP,
                "icmp" => PROTO_ICMP,
                _ => 0,
            }
        } else {
            return Err(zeek_error!("missing protocol"));
        };
        let query = if let Some(query) = rec.get(9) {
            query.to_string()
        } else {
            return Err(zeek_error!("missing query"));
        };
        let answers = rec.get(21).context("missing answer")?;
        let trans_id = if let Some(trans_id) = rec.get(7) {
            if trans_id.eq("-") {
                0
            } else {
                trans_id.parse::<u16>().context("invalid trans_id")?
            }
        } else {
            return Err(zeek_error!("missing trans_id"));
        };
        let rtt: i64 = if let Some(rtt) = rec.get(8) {
            if rtt.eq("-") {
                0
            } else {
                parse_zeek_timestamp_ns(rtt)?
            }
        } else {
            return Err(zeek_error!("missing rtt"));
        };
        let qclass = if let Some(qclass) = rec.get(10) {
            if qclass.eq("-") {
                0
            } else {
                qclass.parse::<u16>().context("invalid qclass")?
            }
        } else {
            return Err(zeek_error!("missing qclass"));
        };
        let qtype = if let Some(qtype) = rec.get(12) {
            if qtype.eq("-") {
                0
            } else {
                qtype.parse::<u16>().context("invalid qtype")?
            }
        } else {
            return Err(zeek_error!("missing qtype"));
        };
        let rcode = if let Some(rcode) = rec.get(14) {
            if rcode.eq("-") {
                0
            } else {
                rcode.parse::<u16>().context("rcode")?
            }
        } else {
            return Err(zeek_error!("missing rcode"));
        };
        let aa_flag = if let Some(aa) = rec.get(16) {
            if aa.eq("T") {
                true
            } else if aa.eq("F") {
                false
            } else {
                return Err(zeek_error!("invalid aa_flag"));
            }
        } else {
            return Err(zeek_error!("missing aa_flag"));
        };
        let tc_flag = if let Some(tc) = rec.get(17) {
            if tc.eq("T") {
                true
            } else if tc.eq("F") {
                false
            } else {
                return Err(zeek_error!("invalid tc_flag"));
            }
        } else {
            return Err(zeek_error!("missing tc_flag"));
        };
        let rd_flag = if let Some(rd) = rec.get(18) {
            if rd.eq("T") {
                true
            } else if rd.eq("F") {
                false
            } else {
                return Err(zeek_error!("invalid rd_flag"));
            }
        } else {
            return Err(zeek_error!("missing rd_flag"));
        };
        let ra_flag = if let Some(ra) = rec.get(19) {
            if ra.eq("T") {
                true
            } else if ra.eq("F") {
                false
            } else {
                return Err(zeek_error!("invalid ra_flag"));
            }
        } else {
            return Err(zeek_error!("missing ra_flag"));
        };
        let ttls = parse_zeek_dns_ttls(rec.get(22).context("missing ttl")?)?;
        let answers = parse_zeek_dns_answers(answers, &query, qclass, &ttls);

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time: time,
                duration: rtt,
                query,
                trans_id,
                rtt,
                qclass,
                qtype,
                rcode,
                aa_flag,
                tc_flag,
                rd_flag,
                ra_flag,
                // Zeek's dns.log does not carry the AD and CD bits, the
                // authority and additional sections, or EDNS.
                ad_flag: false,
                cd_flag: false,
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

/// Parses the `TTLs` column of a Zeek `dns.log` line into whole seconds.
///
/// `-` and `(empty)` give no TTLs. Within the list, a `-` entry or a
/// negative value gives `0`, a value above `u32::MAX` gives `u32::MAX`, and
/// a fraction is dropped; any other entry that is not a finite number,
/// including `NaN` and an infinity, is an error.
fn parse_zeek_dns_ttls(column: &str) -> Result<Vec<u32>> {
    if column == ZEEK_UNSET_FIELD || column == ZEEK_EMPTY_FIELD {
        return Ok(Vec::new());
    }
    column
        .split(',')
        .map(|entry| {
            if entry == ZEEK_UNSET_FIELD {
                return Ok(0);
            }
            let secs = entry
                .parse::<f64>()
                .with_context(|| format!("invalid ttl {entry:?}"))?;
            // `f64::from_str` also accepts `NaN` and infinities in any
            // letter case; none of them is a TTL, so refuse them before the
            // range rules below would clamp an infinity to a bound.
            if !secs.is_finite() {
                Err(zeek_error!("invalid ttl {entry:?}"))
            } else if secs <= 0.0 {
                Ok(0)
            } else if secs >= f64::from(u32::MAX) {
                Ok(u32::MAX)
            } else {
                // Finite and in range, so the conversion truncates the
                // fraction and cannot fail.
                secs.to_u32()
                    .ok_or_else(|| zeek_error!("invalid ttl {entry:?}"))
            }
        })
        .collect()
}

/// Builds the answer-section records of a Zeek `dns.log` line.
///
/// Each comma-separated value of the `answers` column becomes one record
/// owned by the query name, with the query class and the TTL at the same
/// position (`0` where `TTLs` has none). An IPv4 or IPv6 address becomes an
/// A or AAAA record; any other value is kept unchanged as text with an
/// unknown type, since Zeek writes other record data as free text whose
/// type and fields cannot be told apart reliably.
/// `-` and `(empty)` give no records.
fn parse_zeek_dns_answers(
    column: &str,
    query: &str,
    qclass: u16,
    ttls: &[u32],
) -> Vec<DnsResourceRecord> {
    const RTYPE_UNKNOWN: u16 = 0;
    const RTYPE_A: u16 = 1;
    const RTYPE_AAAA: u16 = 28;

    if column == ZEEK_UNSET_FIELD || column == ZEEK_EMPTY_FIELD {
        return Vec::new();
    }
    column
        .split(',')
        .enumerate()
        .map(|(position, value)| {
            let (rtype, data) = match value.parse::<IpAddr>() {
                Ok(addr @ IpAddr::V4(_)) => (RTYPE_A, DnsRecordData::Address(addr)),
                Ok(addr @ IpAddr::V6(_)) => (RTYPE_AAAA, DnsRecordData::Address(addr)),
                Err(_) => (RTYPE_UNKNOWN, DnsRecordData::Text(value.to_string())),
            };
            DnsResourceRecord {
                name: query.to_string(),
                rtype,
                class: qclass,
                ttl: ttls.get(position).copied().unwrap_or_default(),
                data,
            }
        })
        .collect()
}

impl TryFromZeekRecord for Http {
    #[allow(clippy::too_many_lines)]
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let method = if let Some(method) = rec.get(7) {
            method.to_string()
        } else {
            return Err(zeek_error!("missing method"));
        };
        let host = if let Some(host) = rec.get(8) {
            host.to_string()
        } else {
            return Err(zeek_error!("missing host"));
        };
        let uri = if let Some(uri) = rec.get(9) {
            uri.to_string()
        } else {
            return Err(zeek_error!("missing uri"));
        };
        let referer = if let Some(referer) = rec.get(10) {
            referer.to_string()
        } else {
            return Err(zeek_error!("missing referer"));
        };
        let version = if let Some(version) = rec.get(11) {
            version.to_string()
        } else {
            return Err(zeek_error!("missing version"));
        };
        let user_agent = if let Some(user_agent) = rec.get(12) {
            user_agent.to_string()
        } else {
            return Err(zeek_error!("missing user_agent"));
        };
        let request_len = if let Some(request_len) = rec.get(14) {
            if request_len.eq("-") {
                0
            } else {
                request_len
                    .parse::<usize>()
                    .context("invalid request_len")?
            }
        } else {
            return Err(zeek_error!("missing request_len"));
        };
        let response_len = if let Some(response_len) = rec.get(15) {
            if response_len.eq("-") {
                0
            } else {
                response_len
                    .parse::<usize>()
                    .context("invalid response_len")?
            }
        } else {
            return Err(zeek_error!("missing request_len"));
        };
        let status_code = if let Some(status_code) = rec.get(16) {
            if status_code.eq("-") {
                0
            } else {
                status_code.parse::<u16>().context("invalid status code")?
            }
        } else {
            return Err(zeek_error!("missing status code"));
        };
        let status_msg = if let Some(status_msg) = rec.get(17) {
            status_msg.to_string()
        } else {
            return Err(zeek_error!("missing status_msg"));
        };
        let username = if let Some(username) = rec.get(21) {
            username.to_string()
        } else {
            return Err(zeek_error!("missing username"));
        };
        let password = if let Some(password) = rec.get(22) {
            password.to_string()
        } else {
            return Err(zeek_error!("missing password"));
        };
        let orig_filenames: Vec<String> = if let Some(orig_filenames) = rec.get(25) {
            orig_filenames
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing orig_filenames"));
        };
        let orig_mime_types: Vec<String> = if let Some(orig_mime_types) = rec.get(26) {
            orig_mime_types
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing orig_mime_types"));
        };
        let resp_filenames: Vec<String> = if let Some(resp_filenames) = rec.get(28) {
            resp_filenames
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing resp_filenames"));
        };
        let resp_mime_types: Vec<String> = if let Some(resp_mime_types) = rec.get(29) {
            resp_mime_types
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing resp_mime_types"));
        };

        // Merge orig and resp fields into unified fields
        let mut filenames = orig_filenames;
        filenames.extend(resp_filenames);
        let mut mime_types = orig_mime_types;
        mime_types.extend(resp_mime_types);
        // One position per file; the hashes are unknown.
        let file_sha256 = vec![String::new(); filenames.len()];

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                method,
                host,
                uri,
                referer,
                version,
                user_agent,
                request_len,
                response_len,
                status_code,
                status_msg,
                username,
                password,
                cookie: String::new(),
                content_encoding: String::new(),
                content_type: String::new(),
                cache_control: String::new(),
                filenames,
                mime_types,
                body: Vec::new(),
                state: String::new(),
                request_header_names: Vec::new(),
                accept: String::new(),
                connection: String::new(),
                accept_encoding: String::new(),
                accept_language: String::new(),
                pragma: String::new(),
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                file_sha256,
                omitted_files: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromZeekRecord for Kerberos {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_UDP,
                start_time: time,
                duration: 0,
                client_time: 0,
                server_time: 0,
                error_code: 0,
                client_realm: String::new(),
                cname_type: 0,
                cname: Vec::new(),
                realm: String::new(),
                sname_type: 0,
                sname: Vec::new(),
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                msg_type: 0,
                preauth: 0,
                req_etypes: Vec::new(),
                enc_part_etype: None,
                ticket_etype: None,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for Ntlm {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let username = if let Some(username) = rec.get(6) {
            username.to_string()
        } else {
            return Err(zeek_error!("missing username"));
        };
        let hostname = if let Some(hostname) = rec.get(7) {
            hostname.to_string()
        } else {
            return Err(zeek_error!("missing hostname"));
        };
        let domainname = if let Some(domainname) = rec.get(8) {
            domainname.to_string()
        } else {
            return Err(zeek_error!("missing domainname"));
        };
        let success = if let Some(success) = rec.get(12) {
            success.to_string()
        } else {
            return Err(zeek_error!("missing success"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: 0,
                start_time: time,
                duration: 0,
                protocol: String::new(),
                username,
                hostname,
                domainname,
                success,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for Rdp {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let cookie = if let Some(cookie) = rec.get(6) {
            cookie.to_string()
        } else {
            return Err(zeek_error!("missing cookie"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                cookie,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for Smtp {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let mailfrom = if let Some(mailfrom) = rec.get(8) {
            mailfrom.to_string()
        } else {
            return Err(zeek_error!("missing mailfrom"));
        };
        let date = if let Some(date) = rec.get(10) {
            date.to_string()
        } else {
            return Err(zeek_error!("missing date"));
        };
        let from = if let Some(from) = rec.get(11) {
            from.to_string()
        } else {
            return Err(zeek_error!("missing from"));
        };
        let to = if let Some(to) = rec.get(12) {
            to.to_string()
        } else {
            return Err(zeek_error!("missing to"));
        };
        let subject = if let Some(subject) = rec.get(17) {
            subject.to_string()
        } else {
            return Err(zeek_error!("missing subject"));
        };
        let agent = if let Some(agent) = rec.get(23) {
            agent.to_string()
        } else {
            return Err(zeek_error!("missing agent"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                mailfrom,
                date,
                from,
                to,
                subject,
                agent,
                state: String::new(),
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                message_sha256: String::new(),
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromZeekRecord for Ssh {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let client = if let Some(client) = rec.get(10) {
            client.to_string()
        } else {
            return Err(zeek_error!("missing client"));
        };
        let server = if let Some(server) = rec.get(11) {
            server.to_string()
        } else {
            return Err(zeek_error!("missing server"));
        };
        let cipher_alg = if let Some(cipher_alg) = rec.get(12) {
            cipher_alg.to_string()
        } else {
            return Err(zeek_error!("missing cipher_alg"));
        };
        let mac_alg = if let Some(mac_alg) = rec.get(13) {
            mac_alg.to_string()
        } else {
            return Err(zeek_error!("missing mac_alg"));
        };
        let compression_alg = if let Some(compression_alg) = rec.get(14) {
            compression_alg.to_string()
        } else {
            return Err(zeek_error!("missing compression_alg"));
        };
        let kex_alg = if let Some(kex_alg) = rec.get(15) {
            kex_alg.to_string()
        } else {
            return Err(zeek_error!("missing kex_alg"));
        };
        let host_key_alg = if let Some(host_key_alg) = rec.get(16) {
            host_key_alg.to_string()
        } else {
            return Err(zeek_error!("missing host_key_alg"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                client,
                server,
                cipher_alg,
                mac_alg,
                compression_alg,
                kex_alg,
                host_key_alg,
                hassh_algorithms: String::new(),
                hassh: String::new(),
                hassh_server_algorithms: String::new(),
                hassh_server: String::new(),
                client_shka: String::new(),
                server_shka: String::new(),
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for DceRpc {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let duration: i64 = if let Some(rtt) = rec.get(6) {
            if rtt.eq("-") {
                0
            } else {
                parse_zeek_timestamp_ns(rtt)?
            }
        } else {
            return Err(zeek_error!("missing rtt"));
        };
        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                start_time: time,
                proto: 0,
                duration,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                context: Vec::new(),
                request: Vec::new(),
                omitted_contexts: 0,
                omitted_requests: 0,
                pipe: String::new(),
                session_id: 0,
                fid: [0; 16],
                server_guid: [0; 16],
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromZeekRecord for Ftp {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let user = if let Some(user) = rec.get(6) {
            user.to_string()
        } else {
            return Err(zeek_error!("missing user"));
        };
        let password = if let Some(password) = rec.get(7) {
            password.to_string()
        } else {
            return Err(zeek_error!("missing password"));
        };
        let command = if let Some(command) = rec.get(8) {
            command.to_string()
        } else {
            return Err(zeek_error!("missing command"));
        };
        let reply_code = if let Some(reply_code) = rec.get(9) {
            reply_code.to_string()
        } else {
            return Err(zeek_error!("missing reply_code"));
        };
        let reply_msg = if let Some(reply_msg) = rec.get(10) {
            reply_msg.to_string()
        } else {
            return Err(zeek_error!("missing reply_msg"));
        };
        let data_passive = if let Some(data_passive) = rec.get(11) {
            if data_passive.eq("T") {
                true
            } else if data_passive.eq("F") {
                false
            } else {
                return Err(zeek_error!("invalid data_passive"));
            }
        } else {
            return Err(zeek_error!("missing data_passive"));
        };
        let data_orig_addr = if let Some(data_orig_addr) = rec.get(12) {
            data_orig_addr
                .parse::<IpAddr>()
                .context("invalid data source address")?
        } else {
            return Err(zeek_error!("missing data source address"));
        };
        let data_resp_addr = if let Some(data_resp_addr) = rec.get(13) {
            data_resp_addr
                .parse::<IpAddr>()
                .context("invalid data destination address")?
        } else {
            return Err(zeek_error!("missing data destination address"));
        };
        let data_resp_port = if let Some(data_resp_port) = rec.get(14) {
            data_resp_port
                .parse::<u16>()
                .context("invalid data destination port")?
        } else {
            return Err(zeek_error!("missing data destination port"));
        };

        let ftp_command = FtpCommand {
            command,
            reply_code,
            reply_msg,
            data_passive,
            data_orig_addr,
            data_resp_addr,
            data_resp_port,
            file: String::new(),
            file_size: 0,
            file_id: String::new(),
            time: 0,
            file_sha256: String::new(),
            user: String::new(),
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                user,
                password,
                commands: vec![ftp_command],
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                part: 1,
                logins: Vec::new(),
                omitted_logins: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromZeekRecord for Ldap {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            match proto {
                "tcp" => PROTO_TCP,
                "udp" => PROTO_UDP,
                "icmp" => PROTO_ICMP,
                _ => 0,
            }
        } else {
            return Err(zeek_error!("missing protocol"));
        };
        let message_id = if let Some(message_id) = rec.get(7) {
            if message_id.eq("-") {
                0
            } else {
                message_id.parse::<u32>().context("invalid message_id")?
            }
        } else {
            return Err(zeek_error!("missing message_id"));
        };
        let version = if let Some(version) = rec.get(8) {
            if version.eq("-") {
                0
            } else {
                version.parse::<u8>().context("invalid version")?
            }
        } else {
            return Err(zeek_error!("missing version"));
        };
        let opcode = if let Some(opcode) = rec.get(9) {
            opcode
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing opcode"));
        };
        let result = if let Some(result) = rec.get(10) {
            result
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing result"));
        };
        let diagnostic_message = if let Some(diagnostic_message) = rec.get(11) {
            diagnostic_message
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing diagnostic_message"));
        };
        let object = if let Some(object) = rec.get(12) {
            object
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing object"));
        };
        let argument = if let Some(argument) = rec.get(13) {
            argument
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(zeek_error!("missing argument"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time: time,
                duration: 0,
                message_id,
                version,
                opcode,
                result,
                diagnostic_message,
                object,
                argument,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                times: Vec::new(),
                omitted_operations: 0,
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}

impl TryFromZeekRecord for Tls {
    fn try_from_zeek_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        let timestamp_str = rec.get(0).context("missing timestamp")?;
        let time: i64 = parse_zeek_timestamp_ns(timestamp_str)?;
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(zeek_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(zeek_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(zeek_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(zeek_error!("missing destination port"));
        };
        let version = if let Some(version) = rec.get(6) {
            version.to_string()
        } else {
            return Err(zeek_error!("missing version"));
        };
        let server_name = if let Some(server_name) = rec.get(9) {
            server_name.to_string()
        } else {
            return Err(zeek_error!("missing server_name"));
        };
        let last_alert = if let Some(last_alert) = rec.get(11) {
            if last_alert.eq("-") {
                0
            } else {
                last_alert.parse::<u8>().context("invalid last_alert")?
            }
        } else {
            return Err(zeek_error!("missing last_alert"));
        };

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto: PROTO_TCP,
                start_time: time,
                duration: 0,
                server_name,
                alpn_protocol: String::new(),
                ja3: String::new(),
                version,
                client_cipher_suites: Vec::new(),
                client_extensions: Vec::new(),
                cipher: 0,
                extensions: Vec::new(),
                ja3s: String::new(),
                serial: String::new(),
                subject_country: String::new(),
                subject_org_name: String::new(),
                subject_common_name: String::new(),
                validity_not_before: 0,
                validity_not_after: 0,
                subject_alt_name: String::new(),
                issuer_country: String::new(),
                issuer_org_name: String::new(),
                issuer_org_unit_name: String::new(),
                issuer_common_name: String::new(),
                last_alert,
                orig_pkts: 0,
                resp_pkts: 0,
                orig_l2_bytes: 0,
                resp_l2_bytes: 0,
                ja4: String::new(),
                origin: CaptureOrigin::default(),
            },
            time,
        ))
    }
}
