use std::net::IpAddr;

use anyhow::Context;
use giganto_client::ingest::network::{
    Bootp, CaptureOrigin, Conn, DceRpc, DceRpcContext, Dhcp, Dns, Ftp, FtpCommand, FtpLogin, Http,
    Icmp, Kerberos, Ldap, MalformedDns, Mqtt, Nfs, Ntlm, Radius, Rdp, Smb, Smtp, Ssh, Tls,
};

use super::{
    GigantoImportResult, TryFromGigantoRecord, parse_comma_separated, parse_decimal,
    parse_giganto_epoch_decimal_timestamp_ns, parse_giganto_rfc3339_timestamp_ns, parse_hex_array,
    parse_ipv6_prefix, parse_json_or_empty, parse_list, parse_mac_address, parse_optional,
    parse_optional_with, parse_parenthesized_tuples, parse_post_body, parse_text,
};

type Result<T> = GigantoImportResult<T>;

macro_rules! giganto_import_error {
    ($($arg:tt)*) => {
        super::GigantoImportError::from(::anyhow::anyhow!($($arg)*))
    };
}

/// The columns that end every network line, after the record's own columns.
const ORIGIN_COLUMNS: [&str; 3] = ["input_port", "channel_vlan", "vlan"];

/// The columns that end a kind's line: the record's own from `first` on, and
/// then [`ORIGIN_COLUMNS`].
///
/// They start where the lines of an earlier Giganto end or, where an existing
/// column changed its form, at that column.
struct TrailingColumns {
    first: usize,
    names: &'static [&'static str],
}

impl TrailingColumns {
    /// Refuses a line that lacks one of these columns, naming the first one
    /// it lacks.
    ///
    /// This runs before any column is read, so that a line from an earlier
    /// Giganto is refused for the missing column rather than for a column
    /// that had another form or place then. A line that ends even before
    /// these columns is left to the reading of the column it lacks.
    fn require(&self, rec: &csv::StringRecord) -> Result<()> {
        let missing = rec
            .len()
            .checked_sub(self.first)
            .and_then(|present| self.names.iter().chain(&ORIGIN_COLUMNS).nth(present));
        match missing {
            Some(missing) => Err(giganto_import_error!("missing {missing}")),
            None => Ok(()),
        }
    }

    /// Parses the three columns that follow the record's own.
    fn origin(&self, rec: &csv::StringRecord) -> Result<CaptureOrigin> {
        let first = self.first + self.names.len();
        let input_port = parse_text(rec.get(first).context("missing input_port")?);
        let channel_vlan = parse_optional_with(
            rec.get(first + 1).context("missing channel_vlan")?,
            parse_decimal,
        )
        .context("invalid channel_vlan")?;
        let vlan = parse_optional_with(rec.get(first + 2).context("missing vlan")?, parse_decimal)
            .context("invalid vlan")?;
        Ok(CaptureOrigin {
            input_port,
            channel_vlan,
            vlan,
        })
    }
}

const CONN_TRAILING: TrailingColumns = TrailingColumns {
    first: 17,
    names: &["continued", "orig_missed_bytes", "resp_missed_bytes"],
};
const DNS_TRAILING: TrailingColumns = TrailingColumns {
    first: 23,
    names: &[
        "ad_flag",
        "cd_flag",
        "answers",
        "authorities",
        "additionals",
        "edns",
    ],
};
const MALFORMED_DNS_TRAILING: TrailingColumns = TrailingColumns {
    first: 25,
    names: &[],
};
const HTTP_TRAILING: TrailingColumns = TrailingColumns {
    first: 39,
    names: &["file_sha256", "omitted_files"],
};
const RDP_TRAILING: TrailingColumns = TrailingColumns {
    first: 14,
    names: &[],
};
const SMTP_TRAILING: TrailingColumns = TrailingColumns {
    first: 20,
    names: &["message_sha256"],
};
const NTLM_TRAILING: TrailingColumns = TrailingColumns {
    first: 18,
    names: &[],
};
const KERBEROS_TRAILING: TrailingColumns = TrailingColumns {
    first: 22,
    names: &[
        "msg_type",
        "preauth",
        "req_etypes",
        "enc_part_etype",
        "ticket_etype",
    ],
};
const SSH_TRAILING: TrailingColumns = TrailingColumns {
    first: 26,
    names: &[],
};
const DCE_RPC_TRAILING: TrailingColumns = TrailingColumns {
    first: 15,
    names: &[
        "omitted_contexts",
        "omitted_requests",
        "pipe",
        "session_id",
        "fid",
        "server_guid",
    ],
};
// The commands had fewer elements in earlier exports.
const FTP_TRAILING: TrailingColumns = TrailingColumns {
    first: 15,
    names: &["commands", "part", "logins", "omitted_logins"],
};
const MQTT_TRAILING: TrailingColumns = TrailingColumns {
    first: 19,
    names: &["omitted_subscriptions"],
};
const LDAP_TRAILING: TrailingColumns = TrailingColumns {
    first: 20,
    names: &["times", "omitted_operations"],
};
const TLS_TRAILING: TrailingColumns = TrailingColumns {
    first: 34,
    names: &["ja4"],
};
// `fid` was a decimal number in earlier exports.
const SMB_TRAILING: TrailingColumns = TrailingColumns {
    first: 19,
    names: &[
        "fid",
        "create_time",
        "access_time",
        "write_time",
        "change_time",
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
    ],
};
const NFS_TRAILING: TrailingColumns = TrailingColumns {
    first: 15,
    names: &["part"],
};
const BOOTP_TRAILING: TrailingColumns = TrailingColumns {
    first: 24,
    names: &[],
};
const DHCP_TRAILING: TrailingColumns = TrailingColumns {
    first: 42,
    names: &["option_codes", "max_msg_size"],
};
const RADIUS_TRAILING: TrailingColumns = TrailingColumns {
    first: 33,
    names: &[
        "acct_session_time",
        "acct_terminate_cause",
        "framed_ipv6_addrs",
        "framed_ipv6_prefixes",
        "framed_interface_id",
    ],
};
const ICMP_TRAILING: TrailingColumns = TrailingColumns {
    first: 17,
    names: &[],
};

/// The characters escaped in `reply_msg`, `file` and `user` of an FTP command,
/// each with what follows the `%` of its escape sequence.
const FTP_ESCAPES: [(&str, char); 4] = [("25", '%'), ("2C", ','), ("28", '('), ("29", ')')];

impl TryFromGigantoRecord for Conn {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        CONN_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let conn_state = if let Some(conn_state) = rec.get(7) {
            conn_state.to_string()
        } else {
            return Err(giganto_import_error!("missing conn state"));
        };
        let start_time = if let Some(start_time) = rec.get(8) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(9) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let service = if let Some(service) = rec.get(10) {
            service.to_string()
        } else {
            return Err(giganto_import_error!("missing service"));
        };
        let orig_bytes = if let Some(orig_bytes) = rec.get(11) {
            orig_bytes.parse::<u64>().context("invalid source bytes")?
        } else {
            return Err(giganto_import_error!("missing source bytes"));
        };
        let resp_bytes = if let Some(resp_bytes) = rec.get(12) {
            resp_bytes
                .parse::<u64>()
                .context("invalid destination bytes")?
        } else {
            return Err(giganto_import_error!("missing destination bytes"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(13) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(14) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(15) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(16) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let continued = rec
            .get(17)
            .context("missing continued")?
            .parse::<bool>()
            .context("invalid continued")?;
        let orig_missed_bytes =
            parse_decimal::<u64>(rec.get(18).context("missing orig_missed_bytes")?)
                .context("invalid orig_missed_bytes")?;
        let resp_missed_bytes =
            parse_decimal::<u64>(rec.get(19).context("missing resp_missed_bytes")?)
                .context("invalid resp_missed_bytes")?;
        let origin = CONN_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                conn_state,
                start_time,
                duration,
                service,
                orig_bytes,
                resp_bytes,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                continued,
                orig_missed_bytes,
                resp_missed_bytes,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Dns {
    // Network event records intentionally mirror Giganto field names, and
    // integer widths follow the upstream schema rather than shortened locals.
    #[allow(
        clippy::similar_names,
        clippy::cast_possible_truncation,
        clippy::too_many_lines
    )]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        DNS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let query = if let Some(query) = rec.get(13) {
            query.to_string()
        } else {
            return Err(giganto_import_error!("missing query"));
        };
        let trans_id = if let Some(trans_id) = rec.get(14) {
            trans_id.parse::<u16>().context("invalid trans_id")?
        } else {
            return Err(giganto_import_error!("missing trans_id"));
        };
        let rtt = if let Some(rtt) = rec.get(15) {
            rtt.parse::<i64>().context("invalid rtt")?
        } else {
            return Err(giganto_import_error!("missing rtt"));
        };
        let qclass = if let Some(qclass) = rec.get(16) {
            match qclass {
                "C_INTERNET" => 1,
                _ => 0,
            }
        } else {
            return Err(giganto_import_error!("missing qclass"));
        };
        let qtype = if let Some(qtype) = rec.get(17) {
            parse_qtype(qtype)
        } else {
            return Err(giganto_import_error!("missing qtype"));
        };
        let rcode = if let Some(rcode) = rec.get(18) {
            rcode.parse::<u16>().context("rcode")?
        } else {
            return Err(giganto_import_error!("missing rcode"));
        };
        let aa_flag =
            parse_dns_flag(rec.get(19).context("missing aa_flag")?).context("invalid aa_flag")?;
        let tc_flag =
            parse_dns_flag(rec.get(20).context("missing tc_flag")?).context("invalid tc_flag")?;
        let rd_flag =
            parse_dns_flag(rec.get(21).context("missing rd_flag")?).context("invalid rd_flag")?;
        let ra_flag =
            parse_dns_flag(rec.get(22).context("missing ra_flag")?).context("invalid ra_flag")?;
        let ad_flag =
            parse_dns_flag(rec.get(23).context("missing ad_flag")?).context("invalid ad_flag")?;
        let cd_flag =
            parse_dns_flag(rec.get(24).context("missing cd_flag")?).context("invalid cd_flag")?;
        let answers = parse_json_or_empty(rec.get(25).context("missing answers")?)
            .context("invalid answers")?;
        let authorities = parse_json_or_empty(rec.get(26).context("missing authorities")?)
            .context("invalid authorities")?;
        let additionals = parse_json_or_empty(rec.get(27).context("missing additionals")?)
            .context("invalid additionals")?;
        let edns =
            parse_json_or_empty(rec.get(28).context("missing edns")?).context("invalid edns")?;
        let origin = DNS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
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
                ad_flag,
                cd_flag,
                answers,
                authorities,
                additionals,
                edns,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                origin,
            },
            time,
        ))
    }
}

/// Parses a DNS header flag as Giganto exports it, `true` or `false`.
fn parse_dns_flag(s: &str) -> Result<bool> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(giganto_import_error!("{s:?} is neither true nor false")),
    }
}

impl TryFromGigantoRecord for MalformedDns {
    // Network event records intentionally mirror Giganto field names.
    #[allow(clippy::similar_names, clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        MALFORMED_DNS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = rec
            .get(2)
            .context("missing source address")?
            .parse::<IpAddr>()
            .context("invalid source address")?;
        let orig_port = rec
            .get(3)
            .context("missing source port")?
            .parse::<u16>()
            .context("invalid source port")?;
        let resp_addr = rec
            .get(4)
            .context("missing destination address")?
            .parse::<IpAddr>()
            .context("invalid destination address")?;
        let resp_port = rec
            .get(5)
            .context("missing destination port")?
            .parse::<u16>()
            .context("invalid destination port")?;
        let proto = rec
            .get(6)
            .context("missing protocol")?
            .parse::<u8>()
            .context("invalid proto")?;
        let start_time =
            parse_giganto_rfc3339_timestamp_ns(rec.get(7).context("missing start_time")?)?;
        let duration = rec
            .get(8)
            .context("missing duration")?
            .parse::<i64>()
            .context("invalid duration")?;
        let orig_pkts = rec
            .get(9)
            .context("missing source packets")?
            .parse::<u64>()
            .context("invalid source packets")?;
        let resp_pkts = rec
            .get(10)
            .context("missing destination packets")?
            .parse::<u64>()
            .context("invalid destination packets")?;
        let orig_l2_bytes = rec
            .get(11)
            .context("missing source l2 bytes")?
            .parse::<u64>()
            .context("invalid source l2 bytes")?;
        let resp_l2_bytes = rec
            .get(12)
            .context("missing destination l2 bytes")?
            .parse::<u64>()
            .context("invalid destination l2 bytes")?;
        let trans_id = rec
            .get(13)
            .context("missing trans_id")?
            .parse::<u16>()
            .context("invalid trans_id")?;
        let flags = rec
            .get(14)
            .context("missing flags")?
            .parse::<u16>()
            .context("invalid flags")?;
        let question_count = rec
            .get(15)
            .context("missing question_count")?
            .parse::<u16>()
            .context("invalid question_count")?;
        let answer_count = rec
            .get(16)
            .context("missing answer_count")?
            .parse::<u16>()
            .context("invalid answer_count")?;
        let authority_count = rec
            .get(17)
            .context("missing authority_count")?
            .parse::<u16>()
            .context("invalid authority_count")?;
        let additional_count = rec
            .get(18)
            .context("missing additional_count")?
            .parse::<u16>()
            .context("invalid additional_count")?;
        let query_count = rec
            .get(19)
            .context("missing query_count")?
            .parse::<u32>()
            .context("invalid query_count")?;
        let resp_count = rec
            .get(20)
            .context("missing resp_count")?
            .parse::<u32>()
            .context("invalid resp_count")?;
        let query_bytes = rec
            .get(21)
            .context("missing query_bytes")?
            .parse::<u64>()
            .context("invalid query_bytes")?;
        let resp_bytes = rec
            .get(22)
            .context("missing resp_bytes")?
            .parse::<u64>()
            .context("invalid resp_bytes")?;
        let query_body = parse_hex_body(rec.get(23).context("missing query_body")?)?;
        let resp_body = parse_hex_body(rec.get(24).context("missing resp_body")?)?;
        let origin = MALFORMED_DNS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                trans_id,
                flags,
                question_count,
                answer_count,
                authority_count,
                additional_count,
                query_count,
                resp_count,
                query_bytes,
                resp_bytes,
                query_body,
                resp_body,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Http {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        HTTP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let method = if let Some(method) = rec.get(13) {
            method.to_string()
        } else {
            return Err(giganto_import_error!("missing method"));
        };
        let host = if let Some(host) = rec.get(14) {
            host.to_string()
        } else {
            return Err(giganto_import_error!("missing host"));
        };
        let uri = if let Some(uri) = rec.get(15) {
            uri.to_string()
        } else {
            return Err(giganto_import_error!("missing uri"));
        };
        let referer = if let Some(referer) = rec.get(16) {
            referer.to_string()
        } else {
            return Err(giganto_import_error!("missing referer"));
        };
        let version = if let Some(version) = rec.get(17) {
            version.to_string()
        } else {
            return Err(giganto_import_error!("missing version"));
        };
        let user_agent = if let Some(user_agent) = rec.get(18) {
            user_agent.to_string()
        } else {
            return Err(giganto_import_error!("missing user_agent"));
        };
        let request_len = if let Some(request_len) = rec.get(19) {
            request_len
                .parse::<usize>()
                .context("invalid request_len")?
        } else {
            return Err(giganto_import_error!("missing request_len"));
        };
        let response_len = if let Some(response_len) = rec.get(20) {
            response_len
                .parse::<usize>()
                .context("invalid response_len")?
        } else {
            return Err(giganto_import_error!("missing response_len"));
        };
        let status_code = if let Some(status_code) = rec.get(21) {
            status_code.parse::<u16>().context("invalid status code")?
        } else {
            return Err(giganto_import_error!("missing status code"));
        };
        let status_msg = if let Some(status_msg) = rec.get(22) {
            status_msg.to_string()
        } else {
            return Err(giganto_import_error!("missing status_msg"));
        };
        let username = if let Some(username) = rec.get(23) {
            username.to_string()
        } else {
            return Err(giganto_import_error!("missing username"));
        };
        let password = if let Some(password) = rec.get(24) {
            password.to_string()
        } else {
            return Err(giganto_import_error!("missing password"));
        };
        let cookie = if let Some(cookie) = rec.get(25) {
            cookie.to_string()
        } else {
            return Err(giganto_import_error!("missing cookie"));
        };
        let content_encoding = if let Some(content_encoding) = rec.get(26) {
            content_encoding.to_string()
        } else {
            return Err(giganto_import_error!("missing content_encoding"));
        };
        let content_type = if let Some(content_type) = rec.get(27) {
            content_type.to_string()
        } else {
            return Err(giganto_import_error!("missing content_type"));
        };
        let cache_control = if let Some(cache_control) = rec.get(28) {
            cache_control.to_string()
        } else {
            return Err(giganto_import_error!("missing cache_control"));
        };
        let filenames = parse_comma_separated(rec.get(29).context("missing filenames")?)
            .context("invalid filenames")?;
        let mime_types = if let Some(mime_types) = rec.get(30) {
            mime_types
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing mime_types"));
        };
        let body = parse_post_body(rec.get(31).context("missing body")?);
        let state = if let Some(state) = rec.get(32) {
            state.to_string()
        } else {
            return Err(giganto_import_error!("missing state"));
        };
        let request_header_names =
            parse_comma_separated(rec.get(33).context("missing request_header_names")?)
                .context("invalid request_header_names")?;
        let accept = rec.get(34).context("missing accept")?.to_string();
        let connection = rec.get(35).context("missing connection")?.to_string();
        let accept_encoding = rec.get(36).context("missing accept_encoding")?.to_string();
        let accept_language = rec.get(37).context("missing accept_language")?.to_string();
        let pragma = rec.get(38).context("missing pragma")?.to_string();
        let file_sha256 = parse_comma_separated(rec.get(39).context("missing file_sha256")?)
            .context("invalid file_sha256")?;
        let omitted_files = parse_decimal::<u64>(rec.get(40).context("missing omitted_files")?)
            .context("invalid omitted_files")?;
        let origin = HTTP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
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
                cookie,
                content_encoding,
                content_type,
                cache_control,
                filenames,
                mime_types,
                body,
                state,
                request_header_names,
                accept,
                connection,
                accept_encoding,
                accept_language,
                pragma,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                file_sha256,
                omitted_files,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Rdp {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        RDP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };

        let cookie = if let Some(cookie) = rec.get(13) {
            cookie.to_string()
        } else {
            return Err(giganto_import_error!("missing cookie"));
        };
        let origin = RDP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                cookie,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Smtp {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        SMTP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let mailfrom = if let Some(mailfrom) = rec.get(13) {
            mailfrom.to_string()
        } else {
            return Err(giganto_import_error!("missing mailfrom"));
        };
        let date = if let Some(date) = rec.get(14) {
            date.to_string()
        } else {
            return Err(giganto_import_error!("missing date"));
        };
        let from = if let Some(from) = rec.get(15) {
            from.to_string()
        } else {
            return Err(giganto_import_error!("missing from"));
        };
        let to = if let Some(to) = rec.get(16) {
            to.to_string()
        } else {
            return Err(giganto_import_error!("missing to"));
        };
        let subject = if let Some(subject) = rec.get(17) {
            subject.to_string()
        } else {
            return Err(giganto_import_error!("missing subject"));
        };
        let agent = if let Some(agent) = rec.get(18) {
            agent.to_string()
        } else {
            return Err(giganto_import_error!("missing agent"));
        };
        let state = if let Some(state) = rec.get(19) {
            state.to_string()
        } else {
            return Err(giganto_import_error!("missing state"));
        };
        let message_sha256 = parse_text(rec.get(20).context("missing message_sha256")?);
        let origin = SMTP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                mailfrom,
                date,
                from,
                to,
                subject,
                agent,
                state,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                message_sha256,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Ntlm {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        NTLM_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let protocol = if let Some(protocol) = rec.get(13) {
            protocol.to_string()
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let username = if let Some(username) = rec.get(14) {
            username.to_string()
        } else {
            return Err(giganto_import_error!("missing username"));
        };
        let hostname = if let Some(hostname) = rec.get(15) {
            hostname.to_string()
        } else {
            return Err(giganto_import_error!("missing hostname"));
        };
        let domainname = if let Some(domainname) = rec.get(16) {
            domainname.to_string()
        } else {
            return Err(giganto_import_error!("missing domainname"));
        };
        let success = if let Some(success) = rec.get(17) {
            success.to_string()
        } else {
            return Err(giganto_import_error!("missing success"));
        };
        let origin = NTLM_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                protocol,
                username,
                hostname,
                domainname,
                success,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                origin,
            },
            time,
        ))
    }
}

// Network event records intentionally mirror Giganto field names.
#[allow(clippy::too_many_lines, clippy::similar_names)]
impl TryFromGigantoRecord for Kerberos {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        KERBEROS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let client_time: i64 = if let Some(client_time) = rec.get(13) {
            parse_giganto_rfc3339_timestamp_ns(client_time)?
        } else {
            return Err(giganto_import_error!("missing client_time"));
        };
        let server_time: i64 = if let Some(server_time) = rec.get(14) {
            parse_giganto_rfc3339_timestamp_ns(server_time)?
        } else {
            return Err(giganto_import_error!("missing server_time"));
        };
        let error_code = if let Some(error_code) = rec.get(15) {
            error_code.parse::<u32>().context("invalid error_code")?
        } else {
            return Err(giganto_import_error!("missing error_code"));
        };
        let client_realm = if let Some(client_realm) = rec.get(16) {
            client_realm.to_string()
        } else {
            return Err(giganto_import_error!("missing client_realm"));
        };
        let cname_type = if let Some(cname_type) = rec.get(17) {
            cname_type.parse::<u8>().context("invalid cname_type")?
        } else {
            return Err(giganto_import_error!("missing cname_type"));
        };
        let cname = if let Some(cname) = rec.get(18) {
            cname
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing cname"));
        };
        let realm = if let Some(realm) = rec.get(19) {
            realm.to_string()
        } else {
            return Err(giganto_import_error!("missing realm"));
        };
        let sname_type = if let Some(sname_type) = rec.get(20) {
            sname_type.parse::<u8>().context("invalid sname_type")?
        } else {
            return Err(giganto_import_error!("missing sname_type"));
        };
        let sname = if let Some(sname) = rec.get(21) {
            sname
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing sname"));
        };

        let msg_type = rec
            .get(22)
            .context("missing msg_type")?
            .parse::<u8>()
            .context("invalid msg_type")?;
        let preauth = rec
            .get(23)
            .context("missing preauth")?
            .parse::<u8>()
            .context("invalid preauth")?;
        let req_etypes = parse_comma_separated(rec.get(24).context("missing req_etypes")?)
            .context("invalid req_etypes")?;
        let enc_part_etype = parse_optional(rec.get(25).context("missing enc_part_etype")?)
            .context("invalid enc_part_etype")?;
        let ticket_etype = parse_optional(rec.get(26).context("missing ticket_etype")?)
            .context("invalid ticket_etype")?;
        let origin = KERBEROS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                client_time,
                server_time,
                error_code,
                client_realm,
                cname_type,
                cname,
                realm,
                sname_type,
                sname,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                msg_type,
                preauth,
                req_etypes,
                enc_part_etype,
                ticket_etype,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Ssh {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        SSH_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let client = if let Some(client) = rec.get(13) {
            client.to_string()
        } else {
            return Err(giganto_import_error!("missing client"));
        };
        let server = if let Some(server) = rec.get(14) {
            server.to_string()
        } else {
            return Err(giganto_import_error!("missing server"));
        };
        let cipher_alg = if let Some(cipher_alg) = rec.get(15) {
            cipher_alg.to_string()
        } else {
            return Err(giganto_import_error!("missing cipher_alg"));
        };
        let mac_alg = if let Some(mac_alg) = rec.get(16) {
            mac_alg.to_string()
        } else {
            return Err(giganto_import_error!("missing mac_alg"));
        };
        let compression_alg = if let Some(compression_alg) = rec.get(17) {
            compression_alg.to_string()
        } else {
            return Err(giganto_import_error!("missing compression_alg"));
        };
        let kex_alg = if let Some(kex_alg) = rec.get(18) {
            kex_alg.to_string()
        } else {
            return Err(giganto_import_error!("missing kex_alg"));
        };
        let host_key_alg = if let Some(host_key_alg) = rec.get(19) {
            host_key_alg.to_string()
        } else {
            return Err(giganto_import_error!("missing host_key_alg"));
        };
        let hassh_algorithms = if let Some(hassh_algorithms) = rec.get(20) {
            hassh_algorithms.to_string()
        } else {
            return Err(giganto_import_error!("missing hassh_algorithms"));
        };
        let hassh = if let Some(hassh) = rec.get(21) {
            hassh.to_string()
        } else {
            return Err(giganto_import_error!("missing hassh"));
        };
        let hassh_server_algorithms = if let Some(hassh_server_algorithms) = rec.get(22) {
            hassh_server_algorithms.to_string()
        } else {
            return Err(giganto_import_error!("missing hassh_server_algorithms"));
        };
        let hassh_server = if let Some(hassh_server) = rec.get(23) {
            hassh_server.to_string()
        } else {
            return Err(giganto_import_error!("missing hassh_server"));
        };
        let client_shka = if let Some(client_shka) = rec.get(24) {
            client_shka.to_string()
        } else {
            return Err(giganto_import_error!("missing client_shka"));
        };
        let server_shka = if let Some(server_shka) = rec.get(25) {
            server_shka.to_string()
        } else {
            return Err(giganto_import_error!("missing server_shka"));
        };
        let origin = SSH_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                client,
                server,
                cipher_alg,
                mac_alg,
                compression_alg,
                kex_alg,
                host_key_alg,
                hassh_algorithms,
                hassh,
                hassh_server_algorithms,
                hassh_server,
                client_shka,
                server_shka,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for DceRpc {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        DCE_RPC_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let context = if let Some(ctx_str) = rec.get(13) {
            parse_parenthesized_tuples(ctx_str, |inner| {
                let fields: Vec<&str> = inner.split(',').collect();
                if fields.len() != 9 {
                    return Err(anyhow::anyhow!(
                        "invalid DceRpcContext: expected 9 fields, got {}",
                        fields.len()
                    )
                    .into());
                }
                Ok(DceRpcContext {
                    id: fields[0].parse().context("invalid context id")?,
                    abstract_syntax: u128::from_str_radix(fields[1], 16)
                        .context("invalid abstract_syntax")?,
                    abstract_major: fields[2].parse().context("invalid abstract_major")?,
                    abstract_minor: fields[3].parse().context("invalid abstract_minor")?,
                    transfer_syntax: u128::from_str_radix(fields[4], 16)
                        .context("invalid transfer_syntax")?,
                    transfer_major: fields[5].parse().context("invalid transfer_major")?,
                    transfer_minor: fields[6].parse().context("invalid transfer_minor")?,
                    acceptance: fields[7].parse().context("invalid acceptance")?,
                    reason: fields[8].parse().context("invalid reason")?,
                })
            })?
        } else {
            return Err(giganto_import_error!("missing context"));
        };
        let request = parse_comma_separated(rec.get(14).context("missing request")?)
            .context("invalid request")?;
        let omitted_contexts =
            parse_decimal::<u64>(rec.get(15).context("missing omitted_contexts")?)
                .context("invalid omitted_contexts")?;
        let omitted_requests =
            parse_decimal::<u64>(rec.get(16).context("missing omitted_requests")?)
                .context("invalid omitted_requests")?;
        let pipe = parse_text(rec.get(17).context("missing pipe")?);
        let session_id = parse_decimal::<u64>(rec.get(18).context("missing session_id")?)
            .context("invalid session_id")?;
        let fid = parse_hex_array(rec.get(19).context("missing fid")?).context("invalid fid")?;
        let server_guid = parse_hex_array(rec.get(20).context("missing server_guid")?)
            .context("invalid server_guid")?;
        let origin = DCE_RPC_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                context,
                request,
                omitted_contexts,
                omitted_requests,
                pipe,
                session_id,
                fid,
                server_guid,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Ftp {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        FTP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let user = if let Some(user) = rec.get(13) {
            user.to_string()
        } else {
            return Err(giganto_import_error!("missing user"));
        };
        let password = if let Some(password) = rec.get(14) {
            password.to_string()
        } else {
            return Err(giganto_import_error!("missing password"));
        };

        let commands = parse_ftp_commands(rec.get(15).context("missing commands")?)
            .context("invalid commands")?;
        let part =
            parse_decimal::<u32>(rec.get(16).context("missing part")?).context("invalid part")?;
        let logins =
            parse_ftp_logins(rec.get(17).context("missing logins")?).context("invalid logins")?;
        let omitted_logins = parse_decimal::<u64>(rec.get(18).context("missing omitted_logins")?)
            .context("invalid omitted_logins")?;
        let origin = FTP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                user,
                password,
                commands,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                part,
                logins,
                omitted_logins,
                origin,
            },
            time,
        ))
    }
}

/// Parses the command list of an FTP line, `(...),(...)`.
///
/// Exactly one parenthesis is removed at each end, so that one belonging to a
/// value is kept.
fn parse_ftp_commands(s: &str) -> Result<Vec<FtpCommand>> {
    if s == "-" || s.is_empty() {
        return Ok(Vec::new());
    }
    s.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .context("the command list is not enclosed in parentheses")?
        .split("),(")
        .enumerate()
        .map(|(index, command)| {
            parse_ftp_command(command)
                .with_context(|| format!("command {}", index + 1))
                .map_err(super::GigantoImportError::from)
        })
        .collect()
}

/// Parses the login attempts written by the current Giganto export.
fn parse_ftp_logins(s: &str) -> Result<Vec<FtpLogin>> {
    if s == "-" {
        return Ok(Vec::new());
    }
    s.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .context("the login list is not enclosed in parentheses")?
        .split("),(")
        .map(|login| {
            let elements: Vec<&str> = login.split(',').collect();
            let &[time, user, reply_code] = elements.as_slice() else {
                return Err(giganto_import_error!(
                    "expected 3 login elements, got {}",
                    elements.len()
                ));
            };
            Ok(FtpLogin {
                time: parse_giganto_rfc3339_timestamp_ns(time).context("invalid login time")?,
                user: unescape_ftp_element(&parse_text(user)).context("invalid login user")?,
                reply_code: unescape_ftp_element(&parse_text(reply_code))
                    .context("invalid login reply_code")?,
            })
        })
        .collect()
}

/// Parses one FTP command, without its enclosing parentheses.
fn parse_ftp_command(s: &str) -> Result<FtpCommand> {
    let elements: Vec<&str> = s.split(',').collect();
    let &[
        command,
        reply_code,
        reply_msg,
        data_passive,
        data_orig_addr,
        data_resp_addr,
        data_resp_port,
        file,
        file_size,
        file_id,
        time,
        file_sha256,
        user,
    ] = elements.as_slice()
    else {
        return Err(giganto_import_error!(
            "expected 13 elements, got {}",
            elements.len()
        ));
    };

    Ok(FtpCommand {
        command: command.to_string(),
        reply_code: reply_code.to_string(),
        reply_msg: unescape_ftp_element(reply_msg).context("invalid reply message")?,
        data_passive: data_passive
            .parse::<bool>()
            .context("invalid data passive")?,
        data_orig_addr: data_orig_addr
            .parse::<IpAddr>()
            .context("invalid data source address")?,
        data_resp_addr: data_resp_addr
            .parse::<IpAddr>()
            .context("invalid data response address")?,
        data_resp_port: parse_decimal(data_resp_port).context("invalid data response port")?,
        file: unescape_ftp_element(file).context("invalid file")?,
        file_size: parse_decimal(file_size).context("invalid file size")?,
        file_id: file_id.to_string(),
        time: parse_giganto_rfc3339_timestamp_ns(time).context("invalid time")?,
        file_sha256: parse_text(file_sha256),
        // Only an empty name is written as `-`, which has no escape sequence.
        user: unescape_ftp_element(&parse_text(user)).context("invalid user")?,
    })
}

/// Reverses, in one pass, the escaping of an FTP command's element.
fn unescape_ftp_element(s: &str) -> Result<String> {
    let mut parts = s.split('%');
    let mut value = String::with_capacity(s.len());
    value.push_str(parts.next().unwrap_or_default());
    for part in parts {
        let (escaped, rest) = FTP_ESCAPES
            .iter()
            .find_map(|&(code, escaped)| Some((escaped, part.strip_prefix(code)?)))
            .with_context(|| {
                let code: String = part.chars().take(2).collect();
                format!("invalid escape sequence \"%{code}\"")
            })?;
        value.push(escaped);
        value.push_str(rest);
    }
    Ok(value)
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Mqtt {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        MQTT_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let protocol = if let Some(protocol) = rec.get(13) {
            protocol.to_string()
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let version = if let Some(version) = rec.get(14) {
            version.parse::<u8>().context("invalid version")?
        } else {
            return Err(giganto_import_error!("missing version"));
        };
        let client_id = if let Some(client_id) = rec.get(15) {
            client_id.to_string()
        } else {
            return Err(giganto_import_error!("missing client_id"));
        };
        let connack_reason = if let Some(connack_reason) = rec.get(16) {
            connack_reason
                .parse::<u8>()
                .context("invalid connack_reason")?
        } else {
            return Err(giganto_import_error!("missing connack_reason"));
        };
        let subscribe = if let Some(subscribe) = rec.get(17) {
            subscribe
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing subscribe"));
        };
        let suback_reason = parse_comma_separated(rec.get(18).context("missing suback_reason")?)
            .context("invalid suback_reason")?;
        let omitted_subscriptions =
            parse_decimal::<u64>(rec.get(19).context("missing omitted_subscriptions")?)
                .context("invalid omitted_subscriptions")?;
        let origin = MQTT_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                protocol,
                version,
                client_id,
                connack_reason,
                subscribe,
                suback_reason,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                omitted_subscriptions,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Ldap {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        LDAP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let message_id = if let Some(message_id) = rec.get(13) {
            message_id.parse::<u32>().context("invalid message_id")?
        } else {
            return Err(giganto_import_error!("missing message_id"));
        };
        let version = if let Some(version) = rec.get(14) {
            version.parse::<u8>().context("invalid version")?
        } else {
            return Err(giganto_import_error!("missing version"));
        };
        let opcode = if let Some(opcode) = rec.get(15) {
            opcode
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing opcode"));
        };
        let result = if let Some(result) = rec.get(16) {
            result
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing result"));
        };
        let diagnostic_message = if let Some(diagnostic_message) = rec.get(17) {
            diagnostic_message
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing diagnostic_message"));
        };
        let object = if let Some(object) = rec.get(18) {
            object
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing object"));
        };
        let argument = if let Some(argument) = rec.get(19) {
            argument
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing argument"));
        };
        let times = parse_list(
            rec.get(20).context("missing times")?,
            parse_giganto_rfc3339_timestamp_ns,
        )
        .context("invalid times")?;
        let omitted_operations =
            parse_decimal::<u64>(rec.get(21).context("missing omitted_operations")?)
                .context("invalid omitted_operations")?;
        let origin = LDAP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                message_id,
                version,
                opcode,
                result,
                diagnostic_message,
                object,
                argument,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                times,
                omitted_operations,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Tls {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        TLS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let server_name = if let Some(server_name) = rec.get(13) {
            server_name.to_string()
        } else {
            return Err(giganto_import_error!("missing server_name"));
        };
        let alpn_protocol = if let Some(alpn_protocol) = rec.get(14) {
            alpn_protocol.to_string()
        } else {
            return Err(giganto_import_error!("missing alpn_protocol"));
        };
        let ja3 = if let Some(ja3) = rec.get(15) {
            ja3.to_string()
        } else {
            return Err(giganto_import_error!("missing ja3"));
        };
        let version = if let Some(version) = rec.get(16) {
            version.to_string()
        } else {
            return Err(giganto_import_error!("missing version"));
        };

        let client_cipher_suites =
            parse_comma_separated(rec.get(17).context("missing client_cipher_suites")?)
                .context("invalid client_cipher_suites")?;

        let client_extensions =
            parse_comma_separated(rec.get(18).context("missing client_extensions")?)
                .context("invalid client_extensions")?;

        let cipher = if let Some(cipher) = rec.get(19) {
            cipher.parse::<u16>().context("invalid cipher")?
        } else {
            return Err(giganto_import_error!("missing cipher"));
        };

        let extensions = parse_comma_separated(rec.get(20).context("missing extensions")?)
            .context("invalid extensions")?;

        let ja3s = if let Some(ja3s) = rec.get(21) {
            ja3s.to_string()
        } else {
            return Err(giganto_import_error!("missing ja3s"));
        };
        let serial = if let Some(serial) = rec.get(22) {
            serial.to_string()
        } else {
            return Err(giganto_import_error!("missing serial"));
        };
        let subject_country = if let Some(subject_country) = rec.get(23) {
            subject_country.to_string()
        } else {
            return Err(giganto_import_error!("missing subject_country"));
        };
        let subject_org_name = if let Some(subject_org_name) = rec.get(24) {
            subject_org_name.to_string()
        } else {
            return Err(giganto_import_error!("missing subject_org_name"));
        };
        let subject_common_name = if let Some(subject_common_name) = rec.get(25) {
            subject_common_name.to_string()
        } else {
            return Err(giganto_import_error!("missing subject_common_name"));
        };
        let validity_not_before = if let Some(validity_not_before) = rec.get(26) {
            parse_giganto_rfc3339_timestamp_ns(validity_not_before)
                .context("invalid validity_not_before")?
        } else {
            return Err(giganto_import_error!("missing validity_not_before"));
        };
        let validity_not_after = if let Some(validity_not_after) = rec.get(27) {
            parse_giganto_rfc3339_timestamp_ns(validity_not_after)
                .context("invalid validity_not_after")?
        } else {
            return Err(giganto_import_error!("missing validity_not_after"));
        };
        let subject_alt_name = if let Some(subject_alt_name) = rec.get(28) {
            subject_alt_name.to_string()
        } else {
            return Err(giganto_import_error!("missing subject_alt_name"));
        };
        let issuer_country = if let Some(issuer_country) = rec.get(29) {
            issuer_country.to_string()
        } else {
            return Err(giganto_import_error!("missing issuer_country"));
        };
        let issuer_org_name = if let Some(issuer_org_name) = rec.get(30) {
            issuer_org_name.to_string()
        } else {
            return Err(giganto_import_error!("missing issuer_org_name"));
        };
        let issuer_org_unit_name = if let Some(issuer_org_unit_name) = rec.get(31) {
            issuer_org_unit_name.to_string()
        } else {
            return Err(giganto_import_error!("missing issuer_org_unit_name"));
        };
        let issuer_common_name = if let Some(issuer_common_name) = rec.get(32) {
            issuer_common_name.to_string()
        } else {
            return Err(giganto_import_error!("missing issuer_common_name"));
        };
        let last_alert = if let Some(last_alert) = rec.get(33) {
            last_alert.parse::<u8>().context("invalid last_alert")?
        } else {
            return Err(giganto_import_error!("missing last_alert"));
        };
        let ja4 = parse_text(rec.get(34).context("missing ja4")?);
        let origin = TLS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                server_name,
                alpn_protocol,
                ja3,
                version,
                client_cipher_suites,
                client_extensions,
                cipher,
                extensions,
                ja3s,
                serial,
                subject_country,
                subject_org_name,
                subject_common_name,
                validity_not_before,
                validity_not_after,
                subject_alt_name,
                issuer_country,
                issuer_org_name,
                issuer_org_unit_name,
                issuer_common_name,
                last_alert,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                ja4,
                origin,
            },
            time,
        ))
    }
}

#[allow(clippy::too_many_lines)]
impl TryFromGigantoRecord for Smb {
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        SMB_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let command = if let Some(command) = rec.get(13) {
            command.parse::<u16>().context("invalid command")?
        } else {
            return Err(giganto_import_error!("missing command"));
        };
        let path = if let Some(path) = rec.get(14) {
            path.to_string()
        } else {
            return Err(giganto_import_error!("missing path"));
        };
        let service = if let Some(service) = rec.get(15) {
            service.to_string()
        } else {
            return Err(giganto_import_error!("missing service"));
        };
        let file_name = if let Some(file_name) = rec.get(16) {
            file_name.to_string()
        } else {
            return Err(giganto_import_error!("missing file_name"));
        };
        let file_size = if let Some(file_size) = rec.get(17) {
            file_size.parse::<u64>().context("invalid file_size")?
        } else {
            return Err(giganto_import_error!("missing file_size"));
        };
        let resource_type = if let Some(resource_type) = rec.get(18) {
            resource_type
                .parse::<u16>()
                .context("invalid resource_type")?
        } else {
            return Err(giganto_import_error!("missing resource_type"));
        };
        let fid = parse_hex_array(rec.get(19).context("missing fid")?).context("invalid fid")?;
        let create_time = if let Some(create_time) = rec.get(20) {
            create_time.parse::<i64>().context("invalid create_time")?
        } else {
            return Err(giganto_import_error!("missing create_time"));
        };
        let access_time = if let Some(access_time) = rec.get(21) {
            access_time.parse::<i64>().context("invalid access_time")?
        } else {
            return Err(giganto_import_error!("missing access_time"));
        };
        let write_time = if let Some(write_time) = rec.get(22) {
            write_time.parse::<i64>().context("invalid write_time")?
        } else {
            return Err(giganto_import_error!("missing write_time"));
        };
        let change_time = if let Some(change_time) = rec.get(23) {
            change_time.parse::<i64>().context("invalid change_time")?
        } else {
            return Err(giganto_import_error!("missing change_time"));
        };
        let dialect = parse_decimal::<u16>(rec.get(24).context("missing dialect")?)
            .context("invalid dialect")?;
        let status = parse_decimal::<u32>(rec.get(25).context("missing status")?)
            .context("invalid status")?;
        let session_id = parse_decimal::<u64>(rec.get(26).context("missing session_id")?)
            .context("invalid session_id")?;
        let tree_id = parse_decimal::<u32>(rec.get(27).context("missing tree_id")?)
            .context("invalid tree_id")?;
        let user = parse_text(rec.get(28).context("missing user")?);
        let domain = parse_text(rec.get(29).context("missing domain")?);
        let desired_access = parse_decimal::<u32>(rec.get(30).context("missing desired_access")?)
            .context("invalid desired_access")?;
        let create_disposition =
            parse_decimal::<u32>(rec.get(31).context("missing create_disposition")?)
                .context("invalid create_disposition")?;
        let create_action = parse_decimal::<u32>(rec.get(32).context("missing create_action")?)
            .context("invalid create_action")?;
        let read_bytes = parse_decimal::<u64>(rec.get(33).context("missing read_bytes")?)
            .context("invalid read_bytes")?;
        let write_bytes = parse_decimal::<u64>(rec.get(34).context("missing write_bytes")?)
            .context("invalid write_bytes")?;
        let new_file_name = parse_text(rec.get(35).context("missing new_file_name")?);
        let deleted = rec
            .get(36)
            .context("missing deleted")?
            .parse::<bool>()
            .context("invalid deleted")?;
        let encrypted = rec
            .get(37)
            .context("missing encrypted")?
            .parse::<bool>()
            .context("invalid encrypted")?;
        let continued = rec
            .get(38)
            .context("missing continued")?
            .parse::<bool>()
            .context("invalid continued")?;
        let previous_session_id =
            parse_decimal::<u64>(rec.get(39).context("missing previous_session_id")?)
                .context("invalid previous_session_id")?;
        let server_guid = parse_hex_array(rec.get(40).context("missing server_guid")?)
            .context("invalid server_guid")?;
        let min_write_offset =
            parse_decimal::<u64>(rec.get(41).context("missing min_write_offset")?)
                .context("invalid min_write_offset")?;
        let set_file_size = parse_decimal::<u64>(rec.get(42).context("missing set_file_size")?)
            .context("invalid set_file_size")?;
        let rename_replaces = rec
            .get(43)
            .context("missing rename_replaces")?
            .parse::<bool>()
            .context("invalid rename_replaces")?;
        let create_options = parse_decimal::<u32>(rec.get(44).context("missing create_options")?)
            .context("invalid create_options")?;
        let file_attributes = parse_decimal::<u32>(rec.get(45).context("missing file_attributes")?)
            .context("invalid file_attributes")?;
        let server_flags = parse_decimal::<u32>(rec.get(46).context("missing server_flags")?)
            .context("invalid server_flags")?;
        let origin = SMB_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                command,
                path,
                service,
                file_name,
                file_size,
                resource_type,
                fid,
                create_time,
                access_time,
                write_time,
                change_time,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                dialect,
                status,
                session_id,
                tree_id,
                user,
                domain,
                desired_access,
                create_disposition,
                create_action,
                read_bytes,
                write_bytes,
                new_file_name,
                deleted,
                encrypted,
                continued,
                previous_session_id,
                server_guid,
                min_write_offset,
                set_file_size,
                rename_replaces,
                create_options,
                file_attributes,
                server_flags,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Nfs {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        NFS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let read_files = if let Some(read_files) = rec.get(13) {
            read_files
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing read_files"));
        };
        let write_files = if let Some(write_files) = rec.get(14) {
            write_files
                .split(',')
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            return Err(giganto_import_error!("missing write_files"));
        };
        let part =
            parse_decimal::<u32>(rec.get(15).context("missing part")?).context("invalid part")?;
        let origin = NFS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                read_files,
                write_files,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                part,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Bootp {
    // Network event records intentionally mirror Giganto field names.
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        BOOTP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let op = if let Some(op) = rec.get(13) {
            op.parse::<u8>().context("invalid op")?
        } else {
            return Err(giganto_import_error!("missing op"));
        };
        let htype = if let Some(htype) = rec.get(14) {
            htype.parse::<u8>().context("invalid htype")?
        } else {
            return Err(giganto_import_error!("missing htype"));
        };
        let hops = if let Some(hops) = rec.get(15) {
            hops.parse::<u8>().context("invalid hops")?
        } else {
            return Err(giganto_import_error!("missing hops"));
        };
        let xid = if let Some(xid) = rec.get(16) {
            xid.parse::<u32>().context("invalid xid")?
        } else {
            return Err(giganto_import_error!("missing xid"));
        };
        let ciaddr = if let Some(ciaddr) = rec.get(17) {
            ciaddr.parse::<IpAddr>().context("invalid ciaddr")?
        } else {
            return Err(giganto_import_error!("missing ciaddr"));
        };
        let yiaddr = if let Some(yiaddr) = rec.get(18) {
            yiaddr.parse::<IpAddr>().context("invalid yiaddr")?
        } else {
            return Err(giganto_import_error!("missing yiaddr"));
        };
        let siaddr = if let Some(siaddr) = rec.get(19) {
            siaddr.parse::<IpAddr>().context("invalid siaddr")?
        } else {
            return Err(giganto_import_error!("missing siaddr"));
        };
        let giaddr = if let Some(giaddr) = rec.get(20) {
            giaddr.parse::<IpAddr>().context("invalid giaddr")?
        } else {
            return Err(giganto_import_error!("missing giaddr"));
        };

        let chaddr = parse_comma_separated(rec.get(21).context("missing chaddr")?)
            .context("invalid chaddr")?;

        let sname = if let Some(sname) = rec.get(22) {
            sname.to_string()
        } else {
            return Err(giganto_import_error!("missing sname"));
        };
        let file = if let Some(file) = rec.get(23) {
            file.to_string()
        } else {
            return Err(giganto_import_error!("missing file"));
        };
        let origin = BOOTP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                op,
                htype,
                hops,
                xid,
                ciaddr,
                yiaddr,
                siaddr,
                giaddr,
                chaddr,
                sname,
                file,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Dhcp {
    // Network event records intentionally mirror Giganto field names.
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        DHCP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let msg_type = if let Some(msg_type) = rec.get(13) {
            msg_type.parse::<u8>().context("invalid msg_type")?
        } else {
            return Err(giganto_import_error!("missing msg_type"));
        };

        let ciaddr = if let Some(ciaddr) = rec.get(14) {
            ciaddr.parse::<IpAddr>().context("invalid ciaddr")?
        } else {
            return Err(giganto_import_error!("missing ciaddr"));
        };
        let yiaddr = if let Some(yiaddr) = rec.get(15) {
            yiaddr.parse::<IpAddr>().context("invalid yiaddr")?
        } else {
            return Err(giganto_import_error!("missing yiaddr"));
        };
        let siaddr = if let Some(siaddr) = rec.get(16) {
            siaddr.parse::<IpAddr>().context("invalid siaddr")?
        } else {
            return Err(giganto_import_error!("missing siaddr"));
        };
        let giaddr = if let Some(giaddr) = rec.get(17) {
            giaddr.parse::<IpAddr>().context("invalid giaddr")?
        } else {
            return Err(giganto_import_error!("missing giaddr"));
        };
        let subnet_mask = if let Some(subnet_mask) = rec.get(18) {
            subnet_mask
                .parse::<IpAddr>()
                .context("invalid subnet_mask")?
        } else {
            return Err(giganto_import_error!("missing subnet_mask"));
        };

        let router = parse_comma_separated(rec.get(19).context("missing router")?)
            .context("invalid router")?;

        let domain_name_server =
            parse_comma_separated(rec.get(20).context("missing domain_name_server")?)
                .context("invalid domain_name_server")?;

        let req_ip_addr = if let Some(req_ip_addr) = rec.get(21) {
            req_ip_addr
                .parse::<IpAddr>()
                .context("invalid req_ip_addr")?
        } else {
            return Err(giganto_import_error!("missing req_ip_addr"));
        };
        let lease_time = if let Some(lease_time) = rec.get(22) {
            lease_time.parse::<u32>().context("invalid lease_time")?
        } else {
            return Err(giganto_import_error!("missing lease_time"));
        };
        let server_id = if let Some(server_id) = rec.get(23) {
            server_id.parse::<IpAddr>().context("invalid server_id")?
        } else {
            return Err(giganto_import_error!("missing server_id"));
        };

        let param_req_list = parse_comma_separated(rec.get(24).context("missing param_req_list")?)
            .context("invalid param_req_list")?;

        let message = if let Some(message) = rec.get(25) {
            message.to_string()
        } else {
            return Err(giganto_import_error!("missing message"));
        };
        let renewal_time = if let Some(renewal_time) = rec.get(26) {
            renewal_time
                .parse::<u32>()
                .context("invalid renewal_time")?
        } else {
            return Err(giganto_import_error!("missing renewal_time"));
        };
        let rebinding_time = if let Some(rebinding_time) = rec.get(27) {
            rebinding_time
                .parse::<u32>()
                .context("invalid rebinding_time")?
        } else {
            return Err(giganto_import_error!("missing rebinding_time"));
        };

        let class_id = parse_comma_separated(rec.get(28).context("missing class_id")?)
            .context("invalid class_id")?;

        let client_id_type = if let Some(client_id_type) = rec.get(29) {
            client_id_type
                .parse::<u8>()
                .context("invalid client_id_type")?
        } else {
            return Err(giganto_import_error!("missing client_id_type"));
        };
        let client_id = parse_comma_separated(rec.get(30).context("missing client_id")?)
            .context("invalid client_id")?;

        let options = parse_dhcp_options(rec.get(31).context("missing options")?)
            .context("invalid options")?;

        let xid = rec
            .get(32)
            .context("missing xid")?
            .parse::<u32>()
            .context("invalid xid")?;
        let chaddr = parse_comma_separated(rec.get(33).context("missing chaddr")?)
            .context("invalid chaddr")?;
        let src_mac = parse_mac_address(rec.get(34).context("missing src_mac")?)
            .context("invalid src_mac")?;
        let op = rec
            .get(35)
            .context("missing op")?
            .parse::<u8>()
            .context("invalid op")?;
        let htype = rec
            .get(36)
            .context("missing htype")?
            .parse::<u8>()
            .context("invalid htype")?;
        let hops = rec
            .get(37)
            .context("missing hops")?
            .parse::<u8>()
            .context("invalid hops")?;
        let flags = rec
            .get(38)
            .context("missing flags")?
            .parse::<u16>()
            .context("invalid flags")?;
        let sname = rec.get(39).context("missing sname")?.to_string();
        let file = rec.get(40).context("missing file")?.to_string();
        let ip_ttl =
            parse_optional(rec.get(41).context("missing ip_ttl")?).context("invalid ip_ttl")?;
        let option_codes = parse_list(rec.get(42).context("missing option_codes")?, parse_decimal)
            .context("invalid option_codes")?;
        let max_msg_size =
            parse_optional_with(rec.get(43).context("missing max_msg_size")?, parse_decimal)
                .context("invalid max_msg_size")?;
        let origin = DHCP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                msg_type,
                ciaddr,
                yiaddr,
                siaddr,
                giaddr,
                subnet_mask,
                router,
                domain_name_server,
                req_ip_addr,
                lease_time,
                server_id,
                param_req_list,
                message,
                renewal_time,
                rebinding_time,
                class_id,
                client_id_type,
                client_id,
                options,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                xid,
                chaddr,
                src_mac,
                op,
                htype,
                hops,
                flags,
                sname,
                file,
                ip_ttl,
                option_codes,
                max_msg_size,
                origin,
            },
            time,
        ))
    }
}

fn parse_dhcp_options(field: &str) -> Result<Vec<(u8, Vec<u8>)>> {
    if field == "-" {
        return Ok(Vec::new());
    }
    field
        .split(',')
        .map(|entry| {
            let (tag_str, hex_str) = entry
                .split_once(':')
                .context("invalid dhcp option format")?;
            let tag = tag_str.parse::<u8>().context("invalid dhcp option tag")?;
            let mut value = Vec::with_capacity(hex_str.len() / 2);
            for i in (0..hex_str.len()).step_by(2) {
                let byte_str = hex_str
                    .get(i..i + 2)
                    .context("odd-length hex string in dhcp option")?;
                let byte =
                    u8::from_str_radix(byte_str, 16).context("invalid hex byte in dhcp option")?;
                value.push(byte);
            }
            Ok((tag, value))
        })
        .collect()
}

fn parse_qtype(qtype: &str) -> u16 {
    match qtype {
        "A" => 1,
        "NS" => 2,
        "MD" => 3,
        "MF" => 4,
        "CNAME" => 5,
        "SOA" => 6,
        "MB" => 7,
        "MG" => 8,
        "MR" => 9,
        "NULL" => 10,
        "WKS" => 11,
        "PTR" => 12,
        "HINFO" => 13,
        "MINFO" => 14,
        "MX" => 15,
        "TXT" => 16,
        "RP" => 17,
        "AFSDB" => 18,
        "X25" => 19,
        "ISDN" => 20,
        "RT" => 21,
        "NSAP" => 22,
        "NSAP-PTR" => 23,
        "SIG" => 24,
        "KEY" => 25,
        "PX" => 26,
        "GPOS" => 27,
        "AAAA" => 28,
        "LOC" => 29,
        "NXT" => 30,
        "EID" => 31,
        "NIMLOC" => 32,
        "SRV" => 33,
        "ATMA" => 34,
        "NAPTR" => 35,
        "KX" => 36,
        "CERT" => 37,
        "A6" => 38,
        "DNAME" => 39,
        "SINK" => 40,
        "OPT" => 41,
        "APL" => 42,
        "DS" => 43,
        "SSHFP" => 44,
        "IPSECKEY" => 45,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "DHCID" => 49,
        "NSEC50" => 50,
        "NSEC52PARAM" => 51,
        "TLSA" => 52,
        "SMIMEA" => 53,
        "HIP" => 55,
        "NINFO" => 56,
        "RKEY" => 57,
        "TALINK" => 58,
        "CDS" => 59,
        "CDNSKEY" => 60,
        "OPENPGPKEY" => 61,
        "CSYNC" => 62,
        "ZONEMD" => 63,
        "SVCB" => 64,
        "HTTPS" => 65,
        "SPF" => 99,
        _ => 0,
    }
}

impl TryFromGigantoRecord for Radius {
    // Network event records intentionally mirror Giganto field names.
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        RADIUS_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let orig_port = if let Some(orig_port) = rec.get(3) {
            orig_port.parse::<u16>().context("invalid source port")?
        } else {
            return Err(giganto_import_error!("missing source port"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(4) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let resp_port = if let Some(resp_port) = rec.get(5) {
            resp_port
                .parse::<u16>()
                .context("invalid destination port")?
        } else {
            return Err(giganto_import_error!("missing destination port"));
        };
        let proto = if let Some(proto) = rec.get(6) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(7) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(8) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(9) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(10) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(11) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(12) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let id = if let Some(id) = rec.get(13) {
            id.parse::<u8>().context("invalid id")?
        } else {
            return Err(giganto_import_error!("missing id"));
        };
        let code = if let Some(code) = rec.get(14) {
            code.parse::<u8>().context("invalid code")?
        } else {
            return Err(giganto_import_error!("missing code"));
        };
        let resp_code = if let Some(resp_code) = rec.get(15) {
            resp_code.parse::<u8>().context("invalid resp_code")?
        } else {
            return Err(giganto_import_error!("missing resp_code"));
        };
        let auth = if let Some(auth) = rec.get(16) {
            auth.to_string()
        } else {
            return Err(giganto_import_error!("missing auth"));
        };
        let resp_auth = if let Some(resp_auth) = rec.get(17) {
            resp_auth.to_string()
        } else {
            return Err(giganto_import_error!("missing resp_auth"));
        };
        let user_name = parse_comma_separated(rec.get(18).context("missing user_name")?)
            .context("invalid user_name")?;
        let user_passwd = parse_comma_separated(rec.get(19).context("missing user_passwd")?)
            .context("invalid user_passwd")?;
        let chap_passwd = parse_comma_separated(rec.get(20).context("missing chap_passwd")?)
            .context("invalid chap_passwd")?;
        let nas_ip = if let Some(nas_ip) = rec.get(21) {
            nas_ip.parse::<IpAddr>().context("invalid nas_ip")?
        } else {
            return Err(giganto_import_error!("missing nas_ip"));
        };
        let nas_port = if let Some(nas_port) = rec.get(22) {
            nas_port.parse::<u32>().context("invalid nas_port")?
        } else {
            return Err(giganto_import_error!("missing nas_port"));
        };
        let state = parse_comma_separated(rec.get(23).context("missing state")?)
            .context("invalid state")?;
        let nas_id = parse_comma_separated(rec.get(24).context("missing nas_id")?)
            .context("invalid nas_id")?;
        let nas_port_type = if let Some(nas_port_type) = rec.get(25) {
            nas_port_type
                .parse::<u32>()
                .context("invalid nas_port_type")?
        } else {
            return Err(giganto_import_error!("missing nas_port_type"));
        };
        let message = if let Some(message) = rec.get(26) {
            message.to_string()
        } else {
            return Err(giganto_import_error!("missing message"));
        };
        let acct_status_type = rec
            .get(27)
            .context("missing acct_status_type")?
            .parse::<u32>()
            .context("invalid acct_status_type")?;
        let framed_ip = rec
            .get(28)
            .context("missing framed_ip")?
            .parse::<IpAddr>()
            .context("invalid framed_ip")?;
        let calling_station_id =
            parse_comma_separated(rec.get(29).context("missing calling_station_id")?)
                .context("invalid calling_station_id")?;
        let called_station_id =
            parse_comma_separated(rec.get(30).context("missing called_station_id")?)
                .context("invalid called_station_id")?;
        let nas_port_id = parse_comma_separated(rec.get(31).context("missing nas_port_id")?)
            .context("invalid nas_port_id")?;
        let acct_session_id =
            parse_comma_separated(rec.get(32).context("missing acct_session_id")?)
                .context("invalid acct_session_id")?;
        let acct_session_time = parse_optional_with(
            rec.get(33).context("missing acct_session_time")?,
            parse_decimal,
        )
        .context("invalid acct_session_time")?;
        let acct_terminate_cause = parse_optional_with(
            rec.get(34).context("missing acct_terminate_cause")?,
            parse_decimal,
        )
        .context("invalid acct_terminate_cause")?;
        let framed_ipv6_addrs =
            parse_comma_separated(rec.get(35).context("missing framed_ipv6_addrs")?)
                .context("invalid framed_ipv6_addrs")?;
        let framed_ipv6_prefixes = parse_list(
            rec.get(36).context("missing framed_ipv6_prefixes")?,
            parse_ipv6_prefix,
        )
        .context("invalid framed_ipv6_prefixes")?;
        let framed_interface_id = parse_optional_with(
            rec.get(37).context("missing framed_interface_id")?,
            parse_hex_array,
        )
        .context("invalid framed_interface_id")?;
        let origin = RADIUS_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                orig_port,
                resp_addr,
                resp_port,
                proto,
                start_time,
                duration,
                id,
                code,
                resp_code,
                auth,
                resp_auth,
                user_name,
                user_passwd,
                chap_passwd,
                nas_ip,
                nas_port,
                state,
                nas_id,
                nas_port_type,
                message,
                acct_status_type,
                framed_ip,
                calling_station_id,
                called_station_id,
                nas_port_id,
                acct_session_id,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                acct_session_time,
                acct_terminate_cause,
                framed_ipv6_addrs,
                framed_ipv6_prefixes,
                framed_interface_id,
                origin,
            },
            time,
        ))
    }
}

impl TryFromGigantoRecord for Icmp {
    #[allow(clippy::too_many_lines)]
    fn try_from_giganto_record(rec: &csv::StringRecord) -> Result<(Self, i64)> {
        ICMP_TRAILING.require(rec)?;
        let time: i64 = if let Some(timestamp) = rec.get(0) {
            parse_giganto_epoch_decimal_timestamp_ns(timestamp)?
        } else {
            return Err(giganto_import_error!("missing timestamp"));
        };
        let orig_addr = if let Some(orig_addr) = rec.get(2) {
            orig_addr
                .parse::<IpAddr>()
                .context("invalid source address")?
        } else {
            return Err(giganto_import_error!("missing source address"));
        };
        let resp_addr = if let Some(resp_addr) = rec.get(3) {
            resp_addr
                .parse::<IpAddr>()
                .context("invalid destination address")?
        } else {
            return Err(giganto_import_error!("missing destination address"));
        };
        let proto = if let Some(proto) = rec.get(4) {
            proto.parse::<u8>().context("invalid proto")?
        } else {
            return Err(giganto_import_error!("missing protocol"));
        };
        let start_time = if let Some(start_time) = rec.get(5) {
            parse_giganto_rfc3339_timestamp_ns(start_time)?
        } else {
            return Err(giganto_import_error!("missing start_time"));
        };
        let duration = if let Some(duration) = rec.get(6) {
            duration.parse::<i64>().context("invalid duration")?
        } else {
            return Err(giganto_import_error!("missing duration"));
        };
        let orig_pkts = if let Some(orig_pkts) = rec.get(7) {
            orig_pkts.parse::<u64>().context("invalid source packets")?
        } else {
            return Err(giganto_import_error!("missing source packets"));
        };
        let resp_pkts = if let Some(resp_pkts) = rec.get(8) {
            resp_pkts
                .parse::<u64>()
                .context("invalid destination packets")?
        } else {
            return Err(giganto_import_error!("missing destination packets"));
        };
        let orig_l2_bytes = if let Some(orig_l2_bytes) = rec.get(9) {
            orig_l2_bytes
                .parse::<u64>()
                .context("invalid source l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing source l2 bytes"));
        };
        let resp_l2_bytes = if let Some(resp_l2_bytes) = rec.get(10) {
            resp_l2_bytes
                .parse::<u64>()
                .context("invalid destination l2 bytes")?
        } else {
            return Err(giganto_import_error!("missing destination l2 bytes"));
        };
        let icmp_type = if let Some(icmp_type) = rec.get(11) {
            icmp_type.parse::<u8>().context("invalid icmp_type")?
        } else {
            return Err(giganto_import_error!("missing icmp_type"));
        };
        let icmp_code = if let Some(icmp_code) = rec.get(12) {
            icmp_code.parse::<u8>().context("invalid icmp_code")?
        } else {
            return Err(giganto_import_error!("missing icmp_code"));
        };
        let id = if let Some(id) = rec.get(13) {
            id.parse::<u16>().context("invalid id")?
        } else {
            return Err(giganto_import_error!("missing id"));
        };
        let seq_num = if let Some(seq_num) = rec.get(14) {
            seq_num.parse::<u16>().context("invalid seq_num")?
        } else {
            return Err(giganto_import_error!("missing seq_num"));
        };
        let data_len = if let Some(data_len) = rec.get(15) {
            data_len.parse::<u16>().context("invalid data_len")?
        } else {
            return Err(giganto_import_error!("missing data_len"));
        };
        let payload = parse_hex_payload(rec.get(16).context("missing payload")?)
            .context("invalid payload")?;
        let origin = ICMP_TRAILING.origin(rec)?;

        Ok((
            Self {
                orig_addr,
                resp_addr,
                proto,
                start_time,
                duration,
                orig_pkts,
                resp_pkts,
                orig_l2_bytes,
                resp_l2_bytes,
                icmp_type,
                icmp_code,
                id,
                seq_num,
                data_len,
                payload,
                origin,
            },
            time,
        ))
    }
}

/// Parses a comma-separated string of hex byte tokens (e.g. `"8,0,ff,ff"`)
/// into a `Vec<u8>`.  Empty tokens are rejected.
fn parse_hex_tokens(tokens: &str, field: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for token in tokens.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(giganto_import_error!("empty hex token in `{field}`"));
        }
        let value = u8::from_str_radix(token, 16)
            .with_context(|| format!("invalid hex byte `{token}` in `{field}`"))?;
        bytes.push(value);
    }
    Ok(bytes)
}

fn parse_hex_body(field: &str) -> Result<Vec<Vec<u8>>> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Ok(vec![Vec::new()]);
    }
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(giganto_import_error!("invalid hex body: {field}"));
    }

    let inner = &trimmed[1..trimmed.len() - 1];
    let normalized: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    if normalized.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    if !normalized.starts_with('[') || !normalized.ends_with(']') {
        return Err(giganto_import_error!("invalid hex body: {field}"));
    }

    let content = &normalized[1..normalized.len() - 1];
    let mut groups = Vec::new();
    for group in content.split("],[") {
        if group.is_empty() {
            groups.push(Vec::new());
            continue;
        }
        groups.push(parse_hex_tokens(group, field)?);
    }

    Ok(groups)
}

/// Parses a hex payload formatted as `[xx, yy, zz]` (the output of
/// `format_args!("{:x?}", vec)`) into a `Vec<u8>`.
fn parse_hex_payload(field: &str) -> Result<Vec<u8>> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Ok(Vec::new());
    }
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(giganto_import_error!("invalid hex payload: {field}"));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    parse_hex_tokens(inner, field)
}

#[cfg(test)]
mod parse_hex_body_tests {
    use super::parse_hex_body;

    #[test]
    fn empty_inputs() {
        let expected: Vec<Vec<u8>> = vec![vec![]];
        assert_eq!(parse_hex_body("[[]]").unwrap(), expected);
        assert_eq!(parse_hex_body("[]").unwrap(), expected);
        assert_eq!(parse_hex_body("[ ]").unwrap(), expected);
        assert_eq!(parse_hex_body("").unwrap(), expected);
    }

    #[test]
    fn parses_single_group() {
        let parsed = parse_hex_body("[[65, 78, 61]]").unwrap();
        assert_eq!(parsed, vec![vec![0x65, 0x78, 0x61]]);
    }

    #[test]
    fn parses_multiple_groups() {
        let parsed = parse_hex_body("[[65,78],[6d,70]]").unwrap();
        assert_eq!(parsed, vec![vec![0x65, 0x78], vec![0x6d, 0x70]]);

        let parsed = parse_hex_body("[[0a],[],[3d]]").unwrap();
        assert_eq!(parsed, vec![vec![0x0a], vec![], vec![0x3d]]);
    }

    #[test]
    fn rejects_inputs() {
        assert!(parse_hex_body("[65,78]").is_err());
        assert!(parse_hex_body("[[65,78]").is_err());
        assert!(parse_hex_body("[[zz]]").is_err());
        assert!(parse_hex_body(" - ").is_err());
        assert!(parse_hex_body("invalid").is_err());
        assert!(parse_hex_body("[[0a,,3d]]").is_err());
    }
}

#[cfg(test)]
mod parse_hex_payload_tests {
    use super::parse_hex_payload;

    #[test]
    fn empty_inputs() {
        assert_eq!(parse_hex_payload("[]").unwrap(), Vec::<u8>::new());
        assert_eq!(parse_hex_payload("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn parses_valid_payload() {
        assert_eq!(
            parse_hex_payload("[8, 0, ff, ff]").unwrap(),
            vec![0x08, 0x00, 0xff, 0xff]
        );
        assert_eq!(parse_hex_payload("[0a]").unwrap(), vec![0x0a]);
    }

    #[test]
    fn rejects_empty_tokens() {
        assert!(parse_hex_payload("[8,,ff]").is_err());
        assert!(parse_hex_payload("[8,]").is_err());
        assert!(parse_hex_payload("[,8]").is_err());
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(parse_hex_payload("8, 0, ff").is_err());
        assert!(parse_hex_payload("[zz]").is_err());
        assert!(parse_hex_payload("invalid").is_err());
    }
}
