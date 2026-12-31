//! Тесты импорта подписки: share-ссылки, WireGuard `.conf`, Xray JSON,
//! `incy://crypt1/`, `SubscriptionInput` (mock-загрузчик), генерация конфига
//! sing-box и отсутствие секретов в `SubscriptionView`.

use std::collections::BTreeMap;

use perehod_common::{
    ProxyServer, SecretString, SkippedReason, SourceKind, SubscriptionError, SubscriptionInput,
    Transport,
};
use perehod_core::subscription::{
    build_config, crypt1_key_fingerprint_hex, decode_crypt1, decode_incy_link, import_links,
    import_singbox_json, import_subscription, map_utls_fingerprint, normalize_pin,
    parse_share_link, parse_singbox_json, parse_subscription_body, parse_subscription_response,
    parse_subscription_text, parse_wireguard_conf, percent_decode, server_tag,
    singbox::SingboxOptions, IncyLink, SubscriptionFetcher, SubscriptionHttpResponse,
    TELEGRAM_CIDRS,
};

const CRYPT1_VECTOR: &str = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";

fn as_parts(server: &ProxyServer) -> (&str, &str, &str) {
    match server {
        ProxyServer::Vless(s) => (&s.name, s.transport.kind_name(), s.server.as_str()),
        ProxyServer::Vmess(s) => (&s.name, s.transport.kind_name(), s.server.as_str()),
        ProxyServer::Trojan(s) => (&s.name, s.transport.kind_name(), s.server.as_str()),
        ProxyServer::Shadowsocks(s) => (&s.name, "tcp", s.server.as_str()),
        ProxyServer::Hysteria2(s) => (&s.name, "udp", s.server.as_str()),
        ProxyServer::Socks(s) => (&s.name, "tcp", s.server.as_str()),
        ProxyServer::Http(s) => (&s.name, "tcp", s.server.as_str()),
        ProxyServer::Wireguard(s) => (&s.name, "udp", s.peers[0].address.as_str()),
    }
}

#[test]
fn decodes_vless_reality_link() {
    let link = "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef&type=tcp#%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0";
    let server = parse_share_link(link).expect("vless reality");
    let ProxyServer::Vless(vless) = &server else {
        panic!("ожидался vless");
    };
    assert_eq!(vless.name, "Москва");
    assert_eq!(vless.server, "example.com");
    assert_eq!(vless.port, 443);
    assert_eq!(vless.uuid.expose(), "bf000d23-0752-40b4-affe-68f7707a9661");
    assert_eq!(vless.flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(vless.transport, Transport::Tcp);
    let tls = vless.tls.as_ref().expect("tls");
    assert_eq!(tls.server_name.as_deref(), Some("www.microsoft.com"));
    assert_eq!(tls.utls.as_ref().unwrap().fingerprint, "chrome");
    let reality = tls.reality.as_ref().expect("reality");
    assert_eq!(
        reality.public_key.expose(),
        "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
    );
    assert_eq!(reality.short_id, "0123456789abcdef");
}

#[test]
fn decodes_vless_transports_and_skips_unsupported() {
    let ws = "vless://11111111-1111-1111-1111-111111111111@w.example:443?security=tls&type=ws&path=%2Fchat&host=cdn.example#WS";
    let server = parse_share_link(ws).expect("ws");
    match server {
        ProxyServer::Vless(v) => match v.transport {
            Transport::Ws { path, host } => {
                assert_eq!(path.as_deref(), Some("/chat"));
                assert_eq!(host.as_deref(), Some("cdn.example"));
            }
            other => panic!("ожидался ws, получено {other:?}"),
        },
        other => panic!("ожидался vless, получено {other:?}"),
    }
    let grpc = "vless://11111111-1111-1111-1111-111111111111@g.example:443?security=tls&type=grpc&serviceName=gun#gRPC";
    match parse_share_link(grpc).expect("grpc") {
        ProxyServer::Vless(v) => assert_eq!(
            v.transport,
            Transport::Grpc {
                service_name: Some("gun".into())
            }
        ),
        other => panic!("{other:?}"),
    }
    let http = "vless://11111111-1111-1111-1111-111111111111@h.example:443?security=tls&type=http&host=a.example,b.example&path=%2Fh2#H2";
    match parse_share_link(http).expect("http") {
        ProxyServer::Vless(v) => assert_eq!(
            v.transport,
            Transport::Http {
                host: vec!["a.example".into(), "b.example".into()],
                path: Some("/h2".into())
            }
        ),
        other => panic!("{other:?}"),
    }
    for bad_transport in ["xhttp", "kcp", "splithttp"] {
        let link = format!(
            "vless://11111111-1111-1111-1111-111111111111@x.example:443?security=tls&type={bad_transport}"
        );
        assert!(matches!(
            parse_share_link(&link),
            Err(SkippedReason::UnsupportedTransport { .. })
        ));
    }
    // ECH/vcn/fm/spx игнорируются, сервер остаётся.
    let with_extra = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=key&sid=ab&sni=www.example.com&ech=AAAA&spx=%2F&fp=hellochrome_120#extra";
    let server = parse_share_link(with_extra).expect("reality с лишними опциями");
    let ProxyServer::Vless(v) = server else {
        panic!()
    };
    assert_eq!(v.tls.unwrap().utls.unwrap().fingerprint, "chrome");
}

#[test]
fn decodes_trojan_and_pins() {
    let link = "trojan://p%40ss@t.example:8443?security=tls&sni=t.example&type=ws&path=%2Fws&alpn=h2,http/1.1#Trojan";
    let server = parse_share_link(link).expect("trojan");
    let ProxyServer::Trojan(t) = server else {
        panic!()
    };
    assert_eq!(t.password.expose(), "p@ss");
    let tls = t.tls.unwrap();
    assert_eq!(tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(tls.server_name.as_deref(), Some("t.example"));
    assert!(matches!(t.transport, Transport::Ws { .. }));
}

#[test]
fn decodes_vmess_and_shadowsocks() {
    // vmess: base64(JSON)
    let vmess_json = r#"{"v":"2","ps":"VM","add":"v.example","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example","path":"/v","tls":"tls","sni":"v.example"}"#;
    let encoded = base64_std(vmess_json.as_bytes());
    let server = parse_share_link(&format!("vmess://{encoded}")).expect("vmess");
    let ProxyServer::Vmess(v) = server else {
        panic!()
    };
    assert_eq!(v.name, "VM");
    assert_eq!(v.server, "v.example");
    assert_eq!(v.port, 443);
    assert_eq!(v.security, "auto");
    assert!(matches!(v.transport, Transport::Ws { .. }));
    assert!(v.tls.is_some());

    // ss: SIP002 (userinfo base64)
    let userinfo = base64_std(b"aes-256-gcm:secret-pass");
    let ss = parse_share_link(&format!("ss://{userinfo}@s.example:8388#SS")).expect("ss");
    let ProxyServer::Shadowsocks(s) = ss else {
        panic!()
    };
    assert_eq!(s.method, "aes-256-gcm");
    assert_eq!(s.password.expose(), "secret-pass");
    assert_eq!(s.port, 8388);
    assert_eq!(s.name, "SS");

    // ss: legacy — весь base64(method:pass@host:port)
    let legacy = base64_std(b"chacha20-ietf-poly1305:pw@s2.example:8388");
    let ProxyServer::Shadowsocks(s) = parse_share_link(&format!("ss://{legacy}#Legacy")).unwrap()
    else {
        panic!()
    };
    assert_eq!(s.server, "s2.example");
    assert_eq!(s.name, "Legacy");

    // ss с неподдерживаемым плагином
    let with_plugin = parse_share_link(&format!(
        "ss://{userinfo}@s.example:8388?plugin=obfs-local%3Bobfs%3Dhttp#P"
    ))
    .unwrap();
    let ProxyServer::Shadowsocks(s) = with_plugin else {
        panic!()
    };
    let plugin = s.plugin.unwrap();
    assert_eq!(plugin.name, "obfs-local");
    assert_eq!(plugin.opts.as_deref(), Some("obfs=http"));
    assert!(matches!(
        parse_share_link(&format!("ss://{userinfo}@s.example:8388?plugin=kcptun#P")),
        Err(SkippedReason::UnsupportedTransport { .. })
    ));
}

#[test]
fn decodes_hysteria2_variants() {
    let link = "hysteria2://letmein@h.example:443?mport=443,5000-6000&mportHopInt=15&sni=h.example&insecure=1&obfs=salamander&obfs-password=obfs-pass&up=50&down=200&alpn=h3#HY";
    let server = parse_share_link(link).expect("hysteria2");
    let ProxyServer::Hysteria2(h) = server else {
        panic!()
    };
    assert_eq!(h.password.expose(), "letmein");
    assert_eq!(h.port, Some(443));
    assert!(h.tls.insecure);
    assert_eq!(h.tls.server_name.as_deref(), Some("h.example"));
    let options = h.options;
    assert_eq!(
        options.server_ports,
        Some(vec!["443:443".to_owned(), "5000:6000".to_owned()])
    );
    assert_eq!(options.hop_interval_secs, Some(15));
    assert_eq!(options.up_mbps, Some(50));
    assert_eq!(options.down_mbps, Some(200));
    let obfs = options.obfs.unwrap();
    assert_eq!(obfs.kind, "salamander");
    assert_eq!(obfs.password.expose(), "obfs-pass");

    let hy2 = "hy2://pw@h2.example:8443#H2";
    let ProxyServer::Hysteria2(h) = parse_share_link(hy2).unwrap() else {
        panic!()
    };
    assert_eq!(h.port, Some(8443));
    assert_eq!(h.tls.server_name.as_deref(), Some("h2.example"));
    assert!(!h.tls.insecure);

    assert!(matches!(
        parse_share_link("hysteria2://pw@h.example:443?obfs=unknown&obfs-password=x"),
        Err(SkippedReason::UnsupportedTransport { .. })
    ));
    assert!(parse_share_link("hysteria2://pw@h.example").is_err());
}

#[test]
fn decodes_socks_http_and_wireguard_links() {
    let socks = parse_share_link("socks5://user:p%40ss@s.example:1080#S").unwrap();
    let ProxyServer::Socks(s) = socks else {
        panic!()
    };
    assert_eq!(s.username.as_deref(), Some("user"));
    assert_eq!(s.password.as_ref().unwrap().expose(), "p@ss");
    assert_eq!(s.port, 1080);

    let http = parse_share_link("http://u:p@proxy.example:8080#HP").unwrap();
    let ProxyServer::Http(h) = http else { panic!() };
    assert_eq!(h.username.as_deref(), Some("u"));
    assert_eq!(h.tls, None);
    // http без '@' — не прокси-ссылка
    assert!(parse_share_link("http://example.com:8080").is_err());

    let wg = parse_share_link(
        "wireguard://privkey123@wg.example:51820?publickey=pubkey456&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&mtu=1420&reserved=1,22,33&presharedkey=psk#WG",
    )
    .unwrap();
    let ProxyServer::Wireguard(endpoint) = wg else {
        panic!()
    };
    assert_eq!(endpoint.private_key.expose(), "privkey123");
    assert_eq!(endpoint.address, vec!["10.0.0.2/32", "fd00::2/128"]);
    assert_eq!(endpoint.mtu, Some(1420));
    let peer = &endpoint.peers[0];
    assert_eq!(peer.address, "wg.example");
    assert_eq!(peer.port, 51820);
    assert_eq!(peer.public_key.expose(), "pubkey456");
    assert_eq!(peer.reserved, Some(vec![1, 22, 33]));
    assert_eq!(peer.pre_shared_key.as_ref().unwrap().expose(), "psk");
}

#[test]
fn unsupported_protocols_are_skipped() {
    assert!(matches!(
        parse_share_link("tuic://uuid:pw@host:443#T"),
        Err(SkippedReason::UnsupportedProtocol { name }) if name == "tuic"
    ));
    assert!(matches!(
        parse_share_link("hysteria://host:443?auth=x#H"),
        Err(SkippedReason::UnsupportedProtocol { name }) if name == "hysteria"
    ));
    assert!(matches!(
        parse_share_link("ssr://abcdef"),
        Err(SkippedReason::UnsupportedProtocol { name }) if name == "ssr"
    ));
    assert!(matches!(
        parse_share_link("amneziawg://abc"),
        Err(SkippedReason::AmneziaWg)
    ));
    assert!(matches!(
        parse_share_link("vless://broken"),
        Err(SkippedReason::MalformedLink)
    ));
}

#[test]
fn parses_wireguard_conf_and_rejects_awg() {
    let conf = "\
[Interface]
PrivateKey = cHJpdmF0ZQ==
Address = 10.66.0.2/32, fd00::2/128
MTU = 1420
DNS = 1.1.1.1

[Peer]
PublicKey = cHVibGlj
PresharedKey = cHNr
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";
    let server = parse_wireguard_conf(conf).expect("wg conf");
    let ProxyServer::Wireguard(endpoint) = server else {
        panic!()
    };
    assert_eq!(endpoint.private_key.expose(), "cHJpdmF0ZQ==");
    assert_eq!(endpoint.address, vec!["10.66.0.2/32", "fd00::2/128"]);
    assert_eq!(endpoint.mtu, Some(1420));
    let peer = &endpoint.peers[0];
    assert_eq!(peer.address, "wg.example.com");
    assert_eq!(peer.port, 51820);
    assert_eq!(peer.persistent_keepalive_interval, Some(25));

    let awg = format!("{conf}Jc = 4\nS1 = 10\n");
    assert!(matches!(
        parse_wireguard_conf(&awg),
        Err(SkippedReason::AmneziaWg)
    ));
    assert!(matches!(
        parse_wireguard_conf("[Peer]\nPublicKey = x\n"),
        Err(SkippedReason::MalformedLink)
    ));
}

#[test]
fn parses_subscription_bodies() {
    let links = "\
vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#A
#profile-title: Тестовая подписка
#profile-update-interval: 12
#hide-url: true
://routing/onadd/https://ignored.example/r
tuic://uuid:pw@t.example:443#T
vless://22222222-2222-2222-2222-222222222222@b.example:443?security=reality&pbk=k&sid=01&type=xhttp#B
";
    let parsed = parse_subscription_text(links).expect("mixed");
    assert_eq!(parsed.servers.len(), 1);
    assert_eq!(as_parts(&parsed.servers[0]).0, "A");
    assert_eq!(parsed.skipped.len(), 2);
    assert!(matches!(
        parsed.skipped[0].reason,
        SkippedReason::UnsupportedProtocol { .. }
    ));
    assert!(matches!(
        parsed.skipped[1].reason,
        SkippedReason::UnsupportedTransport { .. }
    ));
    assert_eq!(parsed.metadata.title.as_deref(), Some("Тестовая подписка"));
    assert_eq!(parsed.metadata.update_interval_hours, Some(12));
    assert!(parsed.metadata.hide_url);

    // base64 от того же списка
    let encoded = base64_std(links.as_bytes());
    let parsed_b64 = parse_subscription_body(encoded.as_bytes()).expect("base64");
    assert_eq!(parsed_b64.servers.len(), 1);

    // base64 от WG .conf
    let b64_conf = base64_std(b"[Interface]\nPrivateKey = a2V5\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = cHVi\nEndpoint = h.example:51820\n");
    let parsed_conf = parse_subscription_body(b64_conf.as_bytes()).expect("b64 conf");
    assert!(matches!(parsed_conf.servers[0], ProxyServer::Wireguard(_)));

    // JSON-массив: один outbound + один полный Xray-конфиг (skip)
    let json_body = r#"[
        {"protocol":"vless","tag":"json-vless","settings":{"vnext":[{"address":"j.example","port":443,"users":[{"id":"33333333-3333-3333-3333-333333333333","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"j.example"},"wsSettings":{"path":"/j"}}},
        {"inbounds":[],"outbounds":[{"protocol":"freedom"}]}
    ]"#;
    let parsed_json = parse_subscription_text(json_body).expect("json");
    assert_eq!(parsed_json.servers.len(), 1);
    assert_eq!(as_parts(&parsed_json.servers[0]).0, "json-vless");
    assert_eq!(parsed_json.skipped.len(), 1);
    assert_eq!(
        parsed_json.skipped[0].reason,
        SkippedReason::FullXrayConfigUnsupported
    );

    // одиночный полный Xray-конфиг — skip
    let full = r#"{"inbounds":[],"outbounds":[]}"#;
    let parsed_full = parse_subscription_text(full).unwrap();
    assert!(parsed_full.servers.is_empty());
    assert_eq!(
        parsed_full.skipped[0].reason,
        SkippedReason::FullXrayConfigUnsupported
    );

    assert!(matches!(
        parse_subscription_text("{ not json"),
        Err(SubscriptionError::JsonInvalid { .. })
    ));
}

#[test]
fn helpers_percent_and_utls_and_pins() {
    assert_eq!(percent_decode("a%20b%2Fc%D0%9C"), "a b/cМ");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(
        map_utls_fingerprint("chrome").unwrap().fingerprint,
        "chrome"
    );
    assert_eq!(
        map_utls_fingerprint("hellofirefox_148")
            .unwrap()
            .fingerprint,
        "firefox"
    );
    assert_eq!(
        map_utls_fingerprint("randomizednoalpn")
            .unwrap()
            .fingerprint,
        "randomized"
    );
    assert!(map_utls_fingerprint("unsafe").is_none());
    assert_eq!(
        map_utls_fingerprint("unknown-fp").unwrap().fingerprint,
        "chrome"
    );

    let raw_pin = [7u8; 32];
    let std_b64 = base64_std(&raw_pin);
    let url_b64 = std_b64
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned();
    assert_eq!(normalize_pin(&url_b64).as_deref(), Some(std_b64.as_str()));
    assert!(normalize_pin("short").is_none());
}

fn base64_std(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

struct MockFetcher {
    response: Result<SubscriptionHttpResponse, SubscriptionError>,
    requested: Vec<String>,
}

impl SubscriptionFetcher for MockFetcher {
    fn fetch(&mut self, url: &str) -> Result<SubscriptionHttpResponse, SubscriptionError> {
        self.requested.push(url.to_owned());
        self.response.clone()
    }
}

fn response(
    status: u16,
    headers: &[(&str, &str)],
    body: impl Into<Vec<u8>>,
) -> SubscriptionHttpResponse {
    let mut map = BTreeMap::new();
    for (key, value) in headers {
        map.insert((*key).to_owned(), (*value).to_owned());
    }
    SubscriptionHttpResponse {
        status,
        headers: map,
        body: body.into(),
    }
}

#[test]
fn imports_subscription_url_and_hides_secrets() {
    let body = "vless://44444444-4444-4444-4444-444444444444@sub.example:443?security=tls&sni=sub.example#Node1\nhy2://p@h.example:443#HY\n";
    let encoded = base64_std(body.as_bytes());
    let mut fetcher = MockFetcher {
        response: Ok(response(
            200,
            &[
                ("profile-title", "My Provider"),
                ("profile-update-interval", "24"),
                (
                    "subscription-userinfo",
                    "upload=1; download=2; total=100; expire=1800000000000",
                ),
            ],
            encoded.into_bytes(),
        )),
        requested: vec![],
    };
    let input = SubscriptionInput::SubscriptionUrl("https://sub.example.com/token123".into());
    let result = import_subscription(&input, &mut fetcher, Some("2026-12-28T00:00:00Z")).unwrap();
    assert_eq!(fetcher.requested, vec!["https://sub.example.com/token123"]);
    assert_eq!(result.source_kind, SourceKind::SubscriptionUrl);
    assert_eq!(
        result.source_url.as_deref(),
        Some("https://sub.example.com/token123")
    );
    let view = &result.view;
    assert_eq!(view.display_name, "My Provider");
    assert_eq!(view.masked_source, "https://sub.example.com/••••");
    assert_eq!(view.servers_count, 2);
    assert_eq!(view.servers[0].tag, "srv-001");
    assert_eq!(view.servers[0].protocol, "vless");
    assert_eq!(view.servers[1].protocol, "hysteria2");
    assert_eq!(view.update_interval_hours, Some(24));
    assert_eq!(view.userinfo.as_ref().unwrap().expire, Some(1_800_000_000));
    assert_eq!(view.updated_at.as_deref(), Some("2026-12-28T00:00:00Z"));
    assert!(view.id.starts_with("sub-"));

    // В сериализованном SubscriptionView нет секретов.
    let json = serde_json::to_string(view).unwrap();
    for secret in [
        "44444444-4444-4444-4444-444444444444",
        "sub.example.com/token123",
        "hy2://p@",
    ] {
        assert!(!json.contains(secret), "секрет утёк в view: {secret}");
    }
    let debug = format!("{result:?}");
    assert!(!debug.contains("44444444-4444-4444-4444-444444444444"));
}

#[test]
fn import_errors_are_mapped() {
    let input = SubscriptionInput::SubscriptionUrl("https://sub.example.com/token".into());
    let cases: Vec<(SubscriptionHttpResponse, SubscriptionError)> = vec![
        (
            response(404, &[], Vec::new()),
            SubscriptionError::SubscriptionGone,
        ),
        (
            response(410, &[], Vec::new()),
            SubscriptionError::SubscriptionGone,
        ),
        (
            response(403, &[], Vec::new()),
            SubscriptionError::HwidRequired,
        ),
        (
            response(500, &[], Vec::new()),
            SubscriptionError::HttpStatus { status: 500 },
        ),
        (
            response(200, &[], b"not a subscription".to_vec()),
            SubscriptionError::NoSupportedServers,
        ),
    ];
    for (resp, expected) in cases {
        let mut fetcher = MockFetcher {
            response: Ok(resp),
            requested: vec![],
        };
        let error = import_subscription(&input, &mut fetcher, None).unwrap_err();
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected),
            "неожиданная ошибка {error:?}"
        );
    }
    let mut fetcher = MockFetcher {
        response: Err(SubscriptionError::HttpTimeout),
        requested: vec![],
    };
    assert_eq!(
        import_subscription(&input, &mut fetcher, None).unwrap_err(),
        SubscriptionError::HttpTimeout
    );
    // http:// — небезопасно
    let mut fetcher = MockFetcher {
        response: Err(SubscriptionError::HttpTimeout),
        requested: vec![],
    };
    let insecure = SubscriptionInput::SubscriptionUrl("http://sub.example.com/token".into());
    assert_eq!(
        import_subscription(&insecure, &mut fetcher, None).unwrap_err(),
        SubscriptionError::InsecureScheme
    );
    assert!(fetcher.requested.is_empty());
}

#[test]
fn imports_incy_crypt1_key() {
    assert_eq!(
        crypt1_key_fingerprint_hex(),
        perehod_core::subscription::CRYPT1_KEY_FINGERPRINT
    );
    let decoded = decode_crypt1(CRYPT1_VECTOR).unwrap();
    assert_eq!(decoded.url, "https://sub.example.com/test-vector");
    let mut fetcher = MockFetcher {
        response: Ok(response(
            200,
            &[("profile-title", "INCY Provider")],
            "vless://55555555-5555-5555-5555-555555555555@n.example:443?security=tls#N"
                .as_bytes()
                .to_vec(),
        )),
        requested: vec![],
    };
    let input = SubscriptionInput::IncyKey(CRYPT1_VECTOR.to_owned());
    let result = import_subscription(&input, &mut fetcher, None).unwrap();
    assert_eq!(
        fetcher.requested,
        vec!["https://sub.example.com/test-vector"]
    );
    assert_eq!(result.source_kind, SourceKind::Crypt1);
    assert!(result.imported_via_crypt1);
    assert_eq!(result.view.masked_source, "incy://crypt1/••••");
    assert_eq!(result.view.display_name, "INCY Provider");
    assert!(!serde_json::to_string(&result.view)
        .unwrap()
        .contains("crypt1/AAEC"));

    // incy://add/<url>
    let mut fetcher = MockFetcher {
        response: Ok(response(
            200,
            &[],
            "trojan://pw@t.example:443#T".as_bytes().to_vec(),
        )),
        requested: vec![],
    };
    let input = SubscriptionInput::IncyKey("incy://add/https://add.example/sub".into());
    let result = import_subscription(&input, &mut fetcher, None).unwrap();
    assert_eq!(fetcher.requested, vec!["https://add.example/sub"]);
    assert!(!result.imported_via_crypt1);
    assert!(matches!(
        decode_incy_link("incy://crypt9/AAAA"),
        Err(SubscriptionError::UnsupportedCryptScheme { .. })
    ));
    assert!(matches!(
        decode_incy_link("incy://connect"),
        Err(SubscriptionError::UnsupportedDeepLink { .. })
    ));
    let _ = IncyLink::DirectUrl {
        url: String::new(),
        action: String::new(),
    };
}

#[test]
fn imports_links_and_singbox_json() {
    let links = vec![
        "vless://66666666-6666-6666-6666-666666666666@l.example:443?security=tls#L".to_owned(),
        "tuic://x:y@t.example:443#T".to_owned(),
    ];
    let mut fetcher = MockFetcher {
        response: Err(SubscriptionError::HttpTimeout),
        requested: vec![],
    };
    let result = import_subscription(&SubscriptionInput::Links(links), &mut fetcher, None).unwrap();
    assert_eq!(result.source_kind, SourceKind::Links);
    assert_eq!(result.view.servers_count, 1);
    assert_eq!(result.view.skipped.len(), 1);
    assert_eq!(result.view.masked_source, "vless://••••@l.example:443 (+1)");
    assert!(fetcher.requested.is_empty());

    let singbox = r#"{"outbounds":[
        {"type":"vless","tag":"sb-vless","server":"v.example","server_port":443,"uuid":"77777777-7777-7777-7777-777777777777","tls":{"enabled":true,"server_name":"v.example","utls":{"enabled":true,"fingerprint":"chrome"}}},
        {"type":"direct","tag":"direct"},
        {"type":"wireguard","tag":"wg-old","server":"x"}
    ]}"#;
    let result = import_subscription(
        &SubscriptionInput::SingBoxJson(singbox.to_owned()),
        &mut fetcher,
        None,
    )
    .unwrap();
    assert_eq!(result.source_kind, SourceKind::SingBoxJson);
    assert_eq!(result.view.servers_count, 1);
    assert_eq!(result.view.skipped.len(), 1);
    assert!(result.source_url.is_none());
    let (servers, skipped) = parse_singbox_json(singbox).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(skipped.len(), 1);
}

#[test]
fn builds_singbox_config_with_wireguard_endpoint_and_rules() {
    let vless = parse_share_link(
        "vless://88888888-8888-8888-8888-888888888888@v.example:443?security=reality&pbk=PBK&sid=ab&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#V",
    )
    .unwrap();
    let wg = parse_wireguard_conf(
        "[Interface]\nPrivateKey = priv\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = pub\nEndpoint = wg.example:51820\n",
    )
    .unwrap();
    let options = SingboxOptions {
        direct_domains: vec![
            "opencode.ai".into(),
            "github.com".into(),
            "^yandex.ru".into(),
            "bad domain".into(),
        ],
        proxy_domains: vec!["youtube.com".into(), "discord.com".into()],
        telegram_cidrs: TELEGRAM_CIDRS.iter().map(|s| (*s).to_owned()).collect(),
        ..SingboxOptions::default()
    };
    let config = build_config(&[vless, wg], &options).unwrap();
    assert_eq!(config["outbounds"][0]["type"], "vless");
    assert_eq!(config["outbounds"][0]["tag"], "srv-001");
    assert_eq!(config["outbounds"][0]["flow"], "xtls-rprx-vision");
    assert_eq!(
        config["outbounds"][0]["tls"]["reality"]["public_key"],
        "PBK"
    );
    assert_eq!(config["outbounds"][1]["type"], "selector");
    assert_eq!(config["outbounds"][1]["tag"], "proxy");
    assert_eq!(
        config["outbounds"][1]["outbounds"],
        serde_json::json!(["srv-001", "srv-002"])
    );
    assert_eq!(config["outbounds"][2]["type"], "direct");
    assert_eq!(config["endpoints"][0]["type"], "wireguard");
    assert_eq!(config["endpoints"][0]["tag"], "srv-002");
    assert_eq!(config["endpoints"][0]["mtu"], 1408);
    assert_eq!(config["endpoints"][0]["peers"][0]["address"], "wg.example");
    assert_eq!(config["inbounds"][0]["type"], "tun");
    assert_eq!(config["inbounds"][0]["interface_name"], "perehod-tun");
    assert_eq!(config["inbounds"][1]["type"], "mixed");
    assert_eq!(config["dns"]["servers"][0]["type"], "https");
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0]["outbound"], "direct");
    assert_eq!(
        rules[0]["domain_suffix"],
        serde_json::json!(["opencode.ai", "github.com", "yandex.ru"])
    );
    assert_eq!(rules[1]["outbound"], "proxy");
    assert_eq!(rules[2]["outbound"], "proxy");
    assert_eq!(config["route"]["final"], "direct");
    assert_eq!(server_tag(0), "srv-001");
    assert!(matches!(
        build_config(&[], &options),
        Err(perehod_core::subscription::SingboxError::NoServers)
    ));

    // Сериализуется в валидный JSON.
    let text = serde_json::to_string(&config).unwrap();
    assert!(text.contains("\"type\":\"wireguard\""));
}

#[test]
fn singbox_config_passes_singbox_check_when_available() {
    let Ok(exe) = std::env::var("PEREHOD_SINGBOX_EXE") else {
        return;
    };
    let vless = parse_share_link(
        "vless://88888888-8888-8888-8888-888888888888@v.example:443?security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=ab&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#V",
    )
    .unwrap();
    let hy2 = parse_share_link(
        "hysteria2://pw@h.example:443?obfs=salamander&obfs-password=x&insecure=1#H",
    )
    .unwrap();
    let priv_key = base64_std(&[1u8; 32]);
    let pub_key = base64_std(&[2u8; 32]);
    let wg_conf = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = wg.example:51820\n"
    );
    let wg = parse_wireguard_conf(&wg_conf).unwrap();
    let options = SingboxOptions {
        direct_domains: vec!["opencode.ai".into()],
        proxy_domains: vec!["youtube.com".into()],
        telegram_cidrs: TELEGRAM_CIDRS.iter().map(|s| (*s).to_owned()).collect(),
        ..SingboxOptions::default()
    };
    let config = build_config(&[vless, hy2, wg], &options).unwrap();
    let path =
        std::env::temp_dir().join(format!("perehod-singbox-check-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    let output = std::process::Command::new(exe)
        .arg("check")
        .arg("-c")
        .arg(&path)
        .output();
    let _ = std::fs::remove_file(&path);
    let output = output.expect("запуск sing-box check");
    assert!(
        output.status.success(),
        "sing-box check не прошёл: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn secret_wrapper_is_used_for_servers() {
    // Проверка, что модель хранит секреты в SecretString (Debug скрыт).
    let link = "vless://99999999-9999-9999-9999-999999999999@s.example:443?security=tls#S";
    let server = parse_share_link(link).unwrap();
    let debug = format!("{server:?}");
    assert!(!debug.contains("99999999-9999-9999-9999-999999999999"));
    let ProxyServer::Vless(v) = server else {
        panic!()
    };
    assert_eq!(
        v.uuid,
        SecretString::new("99999999-9999-9999-9999-999999999999")
    );
}

#[test]
fn parse_subscription_response_handles_base64_headers_and_crypt1() {
    let link = "vless://aaaaaaaa-1111-2222-3333-444444444444@node.example:443?security=tls#Node";
    let body = {
        // base64 без внешних крейтов: кодируем вручную через тестовый помощник.
        fn b64(input: &[u8]) -> String {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in input.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
                let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
                let triple = (b0 << 16) | (b1 << 8) | b2;
                out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
                out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
                if chunk.len() > 1 {
                    out.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
                } else {
                    out.push('=');
                }
                if chunk.len() > 2 {
                    out.push(ALPHABET[(triple & 0x3f) as usize] as char);
                } else {
                    out.push('=');
                }
            }
            out
        }
        b64(link.as_bytes())
    };
    let mut headers = BTreeMap::new();
    headers.insert("Profile-Title".to_owned(), "My Provider".to_owned());
    headers.insert(
        "Subscription-Userinfo".to_owned(),
        "upload=1; download=2; total=3; expire=1800000000".to_owned(),
    );
    let result = parse_subscription_response(
        "https://sub.example.com/token?x=1",
        200,
        &headers,
        body.as_bytes(),
        Some("2026-12-31T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(result.source_kind, SourceKind::SubscriptionUrl);
    assert!(!result.imported_via_crypt1);
    assert_eq!(result.view.display_name, "My Provider");
    assert_eq!(result.view.servers_count, 1);
    assert_eq!(result.view.servers[0].name, "Node");
    assert_eq!(result.view.masked_source, "https://sub.example.com/••••");
    let userinfo = result.view.userinfo.as_ref().expect("userinfo");
    assert_eq!(userinfo.total, 3);
    assert_eq!(
        result.source_url.as_deref(),
        Some("https://sub.example.com/token?x=1")
    );
    assert_eq!(result.servers.len(), 1);
    assert!(!format!("{:?}", result).contains("aaaaaaaa-1111"));

    // crypt1-контекст: URL — сама ссылка incy://crypt1/..., имя провайдера и маска.
    let crypt_result =
        parse_subscription_response(CRYPT1_VECTOR, 200, &BTreeMap::new(), body.as_bytes(), None)
            .unwrap();
    assert_eq!(crypt_result.source_kind, SourceKind::Crypt1);
    assert!(crypt_result.imported_via_crypt1);
    assert_eq!(crypt_result.view.masked_source, "incy://crypt1/••••");
    assert_eq!(crypt_result.view.display_name, "Подписка");
    assert_eq!(crypt_result.servers.len(), 1);

    // Ошибки статуса/тела и декодирования.
    assert!(matches!(
        parse_subscription_response("https://x.example/", 404, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::SubscriptionGone)
    ));
    assert!(matches!(
        parse_subscription_response("https://x.example/", 401, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::HwidRequired)
    ));
    assert!(matches!(
        parse_subscription_response("https://x.example/", 500, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::HttpStatus { status: 500 })
    ));
    assert!(matches!(
        parse_subscription_response("https://x.example/", 200, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::NoSupportedServers)
    ));
    assert!(matches!(
        parse_subscription_response("http://x.example/", 200, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::InsecureScheme)
    ));
    assert!(matches!(
        parse_subscription_response("incy://crypt1/AAAA", 200, &BTreeMap::new(), b"", None),
        Err(SubscriptionError::Crypt1Malformed { .. })
    ));

    // Аддитивные pub-функции импорта ссылок/JSON без сети.
    let linked = import_links(
        &["vless://bbbbbbbb-1111-2222-3333-444444444444@l.example:443#L".to_owned()],
        None,
    )
    .unwrap();
    assert_eq!(linked.servers.len(), 1);
    let sb = import_singbox_json(
        r#"{"outbounds":[{"type":"trojan","tag":"t","server":"t.example","server_port":443,"password":"pw"}]}"#,
        None,
    )
    .unwrap();
    assert_eq!(sb.servers.len(), 1);
}
