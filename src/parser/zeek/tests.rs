use std::net::IpAddr;

use csv::ReaderBuilder;
use csv::StringRecord;
use giganto_client::ingest::network::{
    CaptureOrigin, Conn, DceRpc, Dns, DnsRecordData, DnsResourceRecord, Ftp, FtpLogin, Http,
    Kerberos, Ldap, Ntlm, Rdp, Smtp, Ssh, Tls,
};

use super::TryFromZeekRecord;

// data from zeek log
#[test]
fn zeek_conn() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
    let data = "1669773412.689790	ClEkJM2Vm5giqnMf4h	192.168.1.77	57655	209.197.168.151	1024	tcp	irc-dcc-data	2.256935	124	42208	SF	-	-	0	ShAdDaFf	28	1592	43	44452	-";

    let rec = stringrecord(data);

    let (conn, _) = Conn::try_from_zeek_record(&rec).unwrap();
    assert!(!conn.continued);
    assert_eq!(conn.orig_missed_bytes, 0);
    assert_eq!(conn.resp_missed_bytes, 0);
    assert_eq!(conn.origin, CaptureOrigin::default());
}

#[test]
fn zeek_http() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	trans_depth	method	host	uri	referer	version	user_agent	origin	request_body_len	response_body_len	status_code	status_msg	info_code	info_msg	tags	username	password	proxied	orig_fuids	orig_filenames	orig_mime_types	resp_fuids	resp_filenames	resp_mime_types
    let data = "1669773412.689790	CHhAvVGS1DHFjwGM9	127.0.0.1	42960	127.0.0.1	80	1	GET	-	/zeek.html	-	-	-	-	0	0	-	-	-	-	(empty)	-	-	-	-	-	-	-	-	-";

    let rec = stringrecord(data);

    let (http, _) = Http::try_from_zeek_record(&rec).unwrap();
    assert_eq!(http.request_header_names, Vec::<String>::new());
    assert_eq!(http.accept, "");
    assert_eq!(http.connection, "");
    assert_eq!(http.accept_encoding, "");
    assert_eq!(http.accept_language, "");
    assert_eq!(http.pragma, "");
    assert_eq!(http.file_sha256.len(), http.filenames.len());
    assert_eq!(http.omitted_files, 0);
    assert_eq!(http.origin, CaptureOrigin::default());
}

#[test]
fn zeek_http_has_an_empty_hash_for_each_file() {
    let line = "1669773412.689790\tCHhAvVGS1DHFjwGM9\t127.0.0.1\t42960\t127.0.0.1\t80\t1\tPOST\t-\t/\t-\t-\t-\t-\t0\t0\t-\t-\t-\t-\t(empty)\t-\t-\t-\tF1,F2\ta.txt,b.txt\ttext/plain\tF3\tc.txt\ttext/plain";
    let (http, _) = Http::try_from_zeek_record(&stringrecord(line)).unwrap();
    assert_eq!(http.filenames, ["a.txt", "b.txt", "c.txt"]);
    assert_eq!(http.file_sha256, ["", "", ""]);
}

#[test]
fn zeek_rdp() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	cookie	result	security_protocol	client_channels	keyboard_layout	client_build	client_name	client_dig_product_id	desktop_width	desktop_height	requested_color_depth	cert_type	cert_count	cert_permanent	encryption_level	encryption_method
    let data = "1669773412.689790	CHhAvVGS1DHFjwGM9	192.168.1.1	54990	192.168.1.2	3389	JOHN-PC  	Success	RDP	rdpdr,rdpsnd,cliprdr,drdynvc	English - United States	RDP 8.1	JOHN-PC-LAPTOP	3c571ed0-3415-474b-ae94-74e151b	1920	1080	16bit	X.509	2	F	Client compatible	128bit";

    let rec = stringrecord(data);

    let (rdp, _) = Rdp::try_from_zeek_record(&rec).unwrap();
    assert_eq!(rdp.origin, CaptureOrigin::default());
}

#[test]
fn zeek_smtp() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	trans_depth	helo	mailfrom	rcptto	date	from	to	cc	reply_to	msg_id	in_reply_to	subject	x_originating_ip	first_received	second_received	last_reply	path	user_agent	tls	fuids
    let data = r#"1669773412.689790	CHhAvVGS1DHFjwGM9	10.10.1.4	1470	74.53.140.153	25	1	GP	gurpartap@patriots.in	raj_deol2002in@yahoo.co.in	Mon, 5 Oct 2009 11:36:07 +0530	"Gurpartap Singh" <gurpartap@patriots.in>	<raj_deol2002in@yahoo.co.in>	-	-	<000301ca4581$ef9e57f0$cedb07d0$@in>	-	SMTP	-	-	-	250 OK id=1Mugho-0003Dg-Un	74.53.140.153,10.10.1.4	Microsoft Office Outlook 12.0	F	FmFp351N5nhsMmAfQg,Fqrb1K5DWEfgy4WU2,FEFYSd1s8Onn9LynKj"#;

    let rec = stringrecord(data);

    let (smtp, _) = Smtp::try_from_zeek_record(&rec).unwrap();
    assert_eq!(smtp.message_sha256, "");
    assert_eq!(smtp.origin, CaptureOrigin::default());
}

#[test]
fn zeek_dns() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	trans_id	rtt	query	qclass	qclass_name	qtype	qtype_name	rcode	rcode_name	AA	TC	RD	RA	Z	answers	TTLs	rejected
    let data = "1669773412.689790	CHhAvVGS1DHFjwGM9	192.168.153.129	50729	192.168.153.2	53	udp	39080	0.017821	upenn.edu	1	C_INTERNET	43	DS	0	NOERROR	F	F	T	T	2	DS 5 1,DS 5 2,RRSIG 43 edu	5.000000,5.000000,5.000000	F";

    let rec = stringrecord(data);

    let (dns, _) = Dns::try_from_zeek_record(&rec).unwrap();
    assert_eq!(dns.query, "upenn.edu");
    assert_eq!(dns.qclass, 1);
    assert_eq!(dns.qtype, 43);
    assert_eq!(
        dns.answers,
        [
            answer("upenn.edu", 0, 1, 5, text("DS 5 1")),
            answer("upenn.edu", 0, 1, 5, text("DS 5 2")),
            answer("upenn.edu", 0, 1, 5, text("RRSIG 43 edu")),
        ]
    );
    assert_zeek_dns_sections_absent(&dns);
}

/// Builds a Zeek `dns.log` line for `example.com` with qclass 1 and the
/// given `answers` and `TTLs` columns.
fn zeek_dns_line(answers: &str, ttls: &str) -> String {
    format!(
        "1669773412.689790\tCHhAvVGS1DHFjwGM9\t192.168.153.129\t50729\t192.168.153.2\t53\t\
         udp\t39080\t0.017821\texample.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t\
         {answers}\t{ttls}\tF"
    )
}

fn zeek_dns_from(answers: &str, ttls: &str) -> Dns {
    Dns::try_from_zeek_record(&stringrecord(&zeek_dns_line(answers, ttls)))
        .unwrap()
        .0
}

fn answer(name: &str, rtype: u16, class: u16, ttl: u32, data: DnsRecordData) -> DnsResourceRecord {
    DnsResourceRecord {
        name: name.to_string(),
        rtype,
        class,
        ttl,
        data,
    }
}

fn text(value: &str) -> DnsRecordData {
    DnsRecordData::Text(value.to_string())
}

fn address(value: &str) -> DnsRecordData {
    DnsRecordData::Address(value.parse().unwrap())
}

/// Asserts the parts of a `Dns` that Zeek's `dns.log` does not carry.
fn assert_zeek_dns_sections_absent(dns: &Dns) {
    assert_eq!(dns.authorities, []);
    assert_eq!(dns.additionals, []);
    assert!(!dns.ad_flag);
    assert!(!dns.cd_flag);
    assert_eq!(dns.edns, None);
    assert_eq!(dns.origin, CaptureOrigin::default());
}

#[test]
fn zeek_dns_typed_answers() {
    let dns = zeek_dns_from(
        "192.0.2.1,2001:db8::1,mail.example.com,::ffff:192.0.2.2",
        "60.000000,3600.900000,-5.000000,0.500000",
    );
    assert_eq!(
        dns.answers,
        [
            answer("example.com", 1, 1, 60, address("192.0.2.1")),
            answer("example.com", 28, 1, 3600, address("2001:db8::1")),
            answer("example.com", 0, 1, 0, text("mail.example.com")),
            answer("example.com", 28, 1, 0, address("::ffff:192.0.2.2")),
        ]
    );
    assert_zeek_dns_sections_absent(&dns);
}

#[test]
fn zeek_dns_answer_class_is_qclass() {
    let line =
        zeek_dns_line("192.0.2.1", "60.000000").replace("\t1\tC_INTERNET\t", "\t3\tC_CHAOS\t");
    let (dns, _) = Dns::try_from_zeek_record(&stringrecord(&line)).unwrap();
    assert_eq!(
        dns.answers,
        [answer("example.com", 1, 3, 60, address("192.0.2.1"))]
    );

    let line = zeek_dns_line("192.0.2.1", "60.000000").replace("\t1\tC_INTERNET\t", "\t-\t-\t");
    let (dns, _) = Dns::try_from_zeek_record(&stringrecord(&line)).unwrap();
    assert_eq!(
        dns.answers,
        [answer("example.com", 1, 0, 60, address("192.0.2.1"))]
    );
}

#[test]
fn zeek_dns_missing_ttls_are_zero() {
    // Fewer TTLs than answers.
    let dns = zeek_dns_from("192.0.2.1,192.0.2.2,192.0.2.3", "60.000000");
    assert_eq!(
        dns.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(),
        [60, 0, 0]
    );

    // No TTLs at all.
    for ttls in ["-", "(empty)"] {
        let dns = zeek_dns_from("192.0.2.1,192.0.2.2", ttls);
        assert_eq!(
            dns.answers,
            [
                answer("example.com", 1, 1, 0, address("192.0.2.1")),
                answer("example.com", 1, 1, 0, address("192.0.2.2")),
            ],
            "TTLs {ttls:?}"
        );
    }

    // `-` entries within the list.
    let dns = zeek_dns_from("192.0.2.1,192.0.2.2,192.0.2.3", "60,-,30");
    assert_eq!(
        dns.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(),
        [60, 0, 30]
    );
}

#[test]
fn zeek_dns_ttl_bounds() {
    let dns = zeek_dns_from(
        "192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5",
        "4294967295.999999,4294967296.000000,1e20,-0.000001,-4294967296.000000",
    );
    assert_eq!(
        dns.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(),
        [u32::MAX, u32::MAX, u32::MAX, 0, 0]
    );
}

#[test]
fn zeek_dns_ttl_that_is_not_a_number_is_refused() {
    for ttls in ["x", "60,x", "60,,30", "", "NaN", "5s"] {
        let line = zeek_dns_line("192.0.2.1,192.0.2.2", ttls);
        assert!(
            Dns::try_from_zeek_record(&stringrecord(&line)).is_err(),
            "TTLs {ttls:?} were accepted"
        );
    }
    // Non-finite values, which `f64` parsing accepts in any letter case, are
    // refused rather than clamped to `0` or `u32::MAX`.
    for ttls in [
        "inf",
        "Inf",
        "INF",
        "+inf",
        "-inf",
        "-INF",
        "infinity",
        "Infinity",
        "INFINITY",
        "-infinity",
        "-Infinity",
        "nan",
        "NAN",
        "60,inf",
        "60,-inf",
        "60,infinity",
    ] {
        let line = zeek_dns_line("192.0.2.1,192.0.2.2", ttls);
        assert!(
            Dns::try_from_zeek_record(&stringrecord(&line)).is_err(),
            "TTLs {ttls:?} were accepted"
        );
    }
    // An entry past the last answer is still checked.
    let line = zeek_dns_line("192.0.2.1", "60,x");
    assert!(Dns::try_from_zeek_record(&stringrecord(&line)).is_err());
}

#[test]
fn zeek_dns_without_answers() {
    for answers in ["-", "(empty)"] {
        let dns = zeek_dns_from(answers, "-");
        assert_eq!(dns.answers, [], "answers {answers:?}");
        assert_zeek_dns_sections_absent(&dns);
    }
}

#[test]
fn zeek_ntlm() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	username	hostname	domainname	server_nb_computer_name	server_dns_computer_name	server_tree_name	success
    let data = "1669773412.689790	CFLRIC3zaTU1loLGxh	192.168.0.173	1073	192.168.0.2	1032	ALeonard	ALEONARD-XP	CNAMIS	SATURN	-	-	-";

    let rec = stringrecord(data);

    let (ntlm, _) = Ntlm::try_from_zeek_record(&rec).unwrap();
    assert_eq!(ntlm.origin, CaptureOrigin::default());
}

#[test]
fn zeek_kerberos() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	request_type	client	service	success	error_msg	from	till	cipher	forwardable	renewable	client_cert_subject	client_cert_fuid	server_cert_subject	server_cert_fuid
    let data = "1669773412.689790	CHhAvVGS1DHFjwGM9	192.168.1.31	64889	192.168.1.32	88	TGS	vladg/VLADG.NET	krbtgt/VLADG.NET	T	-	-	0.000000	aes256-cts-hmac-sha1-96	T	F	-	-	-	-";

    let rec = stringrecord(data);

    let (kerberos, time) = Kerberos::try_from_zeek_record(&rec).unwrap();
    assert_eq!(time, 1_669_773_412_689_790_000);
    assert_eq!(
        kerberos.orig_addr,
        "192.168.1.31".parse::<IpAddr>().unwrap()
    );
    assert_eq!(kerberos.orig_port, 64889);
    assert_eq!(
        kerberos.resp_addr,
        "192.168.1.32".parse::<IpAddr>().unwrap()
    );
    assert_eq!(kerberos.resp_port, 88);
    assert_eq!(kerberos.start_time, time);

    // Zeek's kerberos.log does not carry the identification fields, so they
    // keep their unknown values.
    assert_eq!(kerberos.msg_type, 0);
    assert_eq!(kerberos.preauth, 0);
    assert_eq!(kerberos.req_etypes, [] as [i32; 0]);
    assert_eq!(kerberos.enc_part_etype, None);
    assert_eq!(kerberos.ticket_etype, None);
    assert_eq!(kerberos.origin, CaptureOrigin::default());
}

#[test]
fn zeek_ssh() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	version	auth_success	auth_attempts	direction	client	server	cipher_alg	mac_alg	compression_alg	kex_alg	host_key_alg	host_key
    let data = "1669773412.689790	CUM0KZ3MLUfNB0cl11	192.168.2.1	55179	192.168.2.158	2200	2	T	1	-	SSH-2.0-OpenSSH_6.2	SSH-2.0-paramiko_1.15.2	aes128-ctr	hmac-md5	none	diffie-hellman-group-exchange-sha1	ssh-rsa	60:73:38:44:cb:51:86:65:7f:de:da:a2:2b:5a:57:d5";

    let rec = stringrecord(data);

    let (ssh, _) = Ssh::try_from_zeek_record(&rec).unwrap();
    assert_eq!(ssh.origin, CaptureOrigin::default());
}

#[test]
fn zeek_dce_rpc() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	rtt	named_pipe	endpoint	operation
    let data = "1669773412.689790	CmES5u32sYpV7JYN	192.168.0.173	1066	192.168.0.2	135	0.000375	135	epmapper	ept_map";

    let rec = stringrecord(data);

    let (dce_rpc, _) = DceRpc::try_from_zeek_record(&rec).unwrap();
    assert_eq!(dce_rpc.omitted_contexts, 0);
    assert_eq!(dce_rpc.omitted_requests, 0);
    assert_eq!(dce_rpc.pipe, String::new());
    assert_eq!(dce_rpc.session_id, 0);
    assert_eq!(dce_rpc.fid, [0; 16]);
    assert_eq!(dce_rpc.server_guid, [0; 16]);
    assert_eq!(dce_rpc.origin, CaptureOrigin::default());
}

#[test]
fn zeek_ftp() {
    // ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	user    password    command reply_code  reply_mgs   data_channel.passive   data_channel.orig_h   data_channel.resp_h   data_channel.resp_p
    let data = "1669773412.689790	CmES5u32sYpV7JYN	192.168.4.76	53380	196.216.2.24	21	anonymous	ftp@example.com	EPSV	229	Entering Extended Passive Mode  (|||31746|)	T	192.168.4.76	196.216.2.24	31746";

    let rec = stringrecord(data);

    let (ftp, _) = Ftp::try_from_zeek_record(&rec).unwrap();
    assert_eq!(ftp.commands.len(), 1);
    assert_eq!(ftp.commands[0].time, 0);
    assert_eq!(ftp.commands[0].file_sha256, "");
    assert_eq!(ftp.commands[0].user, "");
    assert_eq!(ftp.part, 1);
    assert_eq!(ftp.logins, [] as [FtpLogin; 0]);
    assert_eq!(ftp.omitted_logins, 0);
    assert_eq!(ftp.origin, CaptureOrigin::default());
}

#[test]
fn zeek_ldap() {
    //ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	message_id	version	opcode	result	diagnostic_message	object	argument
    let data = "1686710041.192255	CHhAvVGS1DHFjwGM9	10.0.0.1	25936	10.0.0.2	3268	tcp	1	3	bind simple	success	-	xxxxxxxxxxx@xx.xxx.xxxxx.net	REDACTED";

    let rec = stringrecord(data);

    let (ldap, _) = Ldap::try_from_zeek_record(&rec).unwrap();
    assert_eq!(ldap.times, [] as [i64; 0]);
    assert_eq!(ldap.omitted_operations, 0);
    assert_eq!(ldap.origin, CaptureOrigin::default());
}

#[test]
fn zeek_tls() {
    //fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	version	cipher	curve	server_name	resumed	last_alert	next_protocol	established	ssl_history	cert_chain_fps	client_cert_chain_fps	sni_matches_cert
    let data = "1686710041.192255	CiGlb63Xpb58HD7LVf	172.30.1.206	43672	211.249.221.105	443	TLSv12	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256	x25519	kakao.com	F	-	h2	T	CsxknGIi	597e3ba5bf295718aa5691d0a153493cb8f2f2691aa10c1f504c1413479bccb6,4bcc5e234fe81ede4eaf883aa19c31335b0b26e85e066b9945e4cb6153eb20c2,cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f	(empty)	T";

    let rec = stringrecord(data);

    let (tls, _) = Tls::try_from_zeek_record(&rec).unwrap();
    assert_eq!(tls.ja4, "");
    assert_eq!(tls.origin, CaptureOrigin::default());
}

fn stringrecord(data: &str) -> StringRecord {
    let rdr = ReaderBuilder::new()
        .delimiter(b'\t')
        .has_headers(false)
        .from_reader(data.as_bytes());

    rdr.into_records().next().unwrap().unwrap()
}
