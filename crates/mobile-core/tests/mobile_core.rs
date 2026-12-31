//! Интеграционные тесты `perehod-mobile-core` (без сети): golden мобильного
//! конфига sing-box 1.14.11, разбор подписки без сети (crypt1/links/singbox/
//! response), нормализация опций, редакция секретов и C ABI smoke.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use perehod_common::{ProxyServer, SubscriptionInput};
use perehod_core::subscription::{
    decode_incy_link, import_subscription, parse_share_link, parse_wireguard_conf, IncyLink,
    TELEGRAM_CIDRS,
};
use perehod_mobile_core::{
    build_config_from_json, build_mobile_config, decode_incy, normalized_options,
    parse_subscription_json, MobileError, MobileOptions,
};
use serde_json::{json, Value};

const CRYPT1_VECTOR: &str = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";
const VLESS_LINK: &str = "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef#Example";
const VLESS_UUID: &str = "bf000d23-0752-40b4-affe-68f7707a9661";

fn vless_fixture() -> ProxyServer {
    parse_share_link(VLESS_LINK).expect("vless fixture")
}

fn base64_standard(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

#[test]
fn golden_mobile_config_matches_template() {
    let servers = vec![vless_fixture()];
    let config = build_mobile_config(&servers, &MobileOptions::default()).expect("конфиг");
    let golden: Value =
        serde_json::from_str(include_str!("fixtures/mobile-golden.json")).expect("golden JSON");
    assert_eq!(config, golden);

    // Явные проверки ключевых инвариантов шаблона.
    let tun = &config["inbounds"][0];
    assert_eq!(tun["type"], "tun");
    assert_eq!(tun["tag"], "tun-in");
    assert_eq!(tun["address"], json!(["172.19.0.1/30"]));
    assert_eq!(tun["mtu"], 1500);
    assert_eq!(tun["auto_route"], true);
    assert_eq!(tun["dns_mode"], "hijack");
    let tun_obj = tun.as_object().unwrap();
    for forbidden in ["interface_name", "strict_route", "stack"] {
        assert!(!tun_obj.contains_key(forbidden), "tun.{forbidden} запрещён");
    }
    assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
    assert!(config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|inbound| inbound["type"] != "mixed"));

    assert_eq!(config["log"]["level"], "warn");
    assert_eq!(config["dns"]["final"], "local");
    assert_eq!(config["dns"]["reverse_mapping"], true);
    let dns_servers = config["dns"]["servers"].as_array().unwrap();
    assert_eq!(dns_servers[0], json!({"type": "local", "tag": "local"}));
    assert_eq!(dns_servers[1]["type"], "https");
    assert_eq!(dns_servers[1]["tag"], "doh-proxy");
    assert_eq!(dns_servers[1]["server"], "dns.google");
    assert_eq!(dns_servers[1]["server_port"], 443);
    assert_eq!(dns_servers[1]["path"], "/dns-query");
    assert_eq!(dns_servers[1]["detour"], "proxy");
    assert_eq!(config["dns"]["rules"][0]["server"], "doh-proxy");
    assert_eq!(
        config["dns"]["rules"][0]["domain_suffix"],
        config["route"]["rules"][4]["domain_suffix"]
    );

    let route = config["route"].as_object().unwrap();
    assert!(!route.contains_key("auto_detect_interface"));
    assert_eq!(config["route"]["final"], "direct");
    assert_eq!(config["route"]["default_domain_resolver"], "local");
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 6);
    assert_eq!(rules[0], json!({"action": "sniff"}));
    assert_eq!(rules[1], json!({"protocol": "dns", "action": "hijack-dns"}));
    assert_eq!(
        rules[2],
        json!({"ip_is_private": true, "action": "route", "outbound": "direct"})
    );
    assert_eq!(rules[3]["outbound"], "direct");
    assert_eq!(rules[4]["outbound"], "proxy");
    assert_eq!(rules[5]["outbound"], "proxy");
    assert!(rules[5]["ip_cidr"].is_array());
    assert_eq!(
        rules[5]["ip_cidr"].as_array().unwrap().len(),
        TELEGRAM_CIDRS.len()
    );

    let outbounds = config["outbounds"].as_array().unwrap();
    assert_eq!(outbounds.len(), 3);
    assert_eq!(outbounds[0]["tag"], "srv-001");
    assert_eq!(outbounds[0]["uuid"], VLESS_UUID);
    assert_eq!(outbounds[1]["type"], "selector");
    assert_eq!(outbounds[1]["tag"], "proxy");
    assert_eq!(outbounds[1]["outbounds"], json!(["srv-001"]));
    assert_eq!(outbounds[1]["default"], "srv-001");
    assert_eq!(outbounds[2], json!({"type": "direct", "tag": "direct"}));
    assert!(outbounds.iter().all(|outbound| outbound["type"] != "block"));
    assert!(config.get("endpoints").is_none());
}

#[test]
fn wireguard_goes_to_endpoints_and_selector_lists_all_tags() {
    let vless = vless_fixture();
    let priv_key = base64_standard(&[1u8; 32]);
    let pub_key = base64_standard(&[2u8; 32]);
    let wg_conf = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = wg.example:51820\n"
    );
    let wg = parse_wireguard_conf(&wg_conf).expect("wg fixture");
    let config = build_mobile_config(&[vless, wg], &MobileOptions::default()).unwrap();
    let outbounds = config["outbounds"].as_array().unwrap();
    assert_eq!(outbounds.len(), 3);
    assert_eq!(outbounds[0]["type"], "vless");
    assert_eq!(outbounds[0]["tag"], "srv-001");
    assert_eq!(outbounds[1]["type"], "selector");
    assert_eq!(outbounds[1]["outbounds"], json!(["srv-001", "srv-002"]));
    assert_eq!(outbounds[1]["default"], "srv-001");
    let endpoints = config["endpoints"].as_array().unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0]["type"], "wireguard");
    assert_eq!(endpoints[0]["tag"], "srv-002");
    assert_eq!(endpoints[0]["address"], json!(["10.0.0.2/32"]));
    assert_eq!(endpoints[0]["mtu"], 1408);
    assert_eq!(endpoints[0]["peers"][0]["address"], "wg.example");
    assert_eq!(endpoints[0]["peers"][0]["port"], 51820);
    assert_eq!(endpoints[0]["peers"][0]["public_key"], pub_key);
    assert_eq!(endpoints[0]["private_key"], priv_key);
    assert_eq!(
        endpoints[0]["peers"][0]["allowed_ips"],
        json!(["0.0.0.0/0", "::/0"])
    );

    // Конфиг из одного WireGuard: selector ссылается на endpoint-тег, outbound-ов серверов нет.
    let wg_conf = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = wg.example:51820\n"
    );
    let wg_only = parse_wireguard_conf(&wg_conf).unwrap();
    let config = build_mobile_config(&[wg_only], &MobileOptions::default()).unwrap();
    assert_eq!(config["outbounds"].as_array().unwrap().len(), 2);
    assert_eq!(config["outbounds"][0]["tag"], "proxy");
    assert_eq!(config["outbounds"][0]["default"], "srv-001");
    assert_eq!(config["endpoints"][0]["tag"], "srv-001");
}

#[test]
fn custom_options_normalize_and_merge_domains() {
    let options = MobileOptions {
        direct_domains: vec![
            "  https://WWW.Gosuslugi.RU/ ",
            "github.com.",
            "*.Example.ORG",
            "github.com",
            "bad domain",
            "singlelabel",
            "1.2.3.4",
            "a..b.example",
            "-bad.example",
            "vless://11111111-1111-1111-1111-111111111111@node.example:443#X",
            "https://user:pass@bank.example/",
            "incy://crypt1/AAAA",
            "москва.рф",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        proxy_domains: vec!["youtube.com".into(), "YouTube.COM".into()],
        custom_proxy_domains: vec!["  Patreon.com/path?x=1 ".into(), "www.discord.gg".into()],
        telegram_cidrs: vec![
            "91.105.192.0/23".into(),
            "91.105.192.0/23".into(),
            "not-a-cidr".into(),
            "10.0.0.0/33".into(),
            "2001:0DB8::/32".into(),
        ],
        doh_server: "https://dns.quad9.net/dns-query".into(),
        mtu: 1400,
    };
    let normalized = normalized_options(&options).unwrap();
    assert_eq!(
        normalized.direct_domains,
        vec!["gosuslugi.ru", "github.com", "example.org"]
    );
    assert_eq!(
        normalized.proxy_domains,
        vec!["youtube.com", "patreon.com", "discord.gg"]
    );
    assert_eq!(
        normalized.telegram_cidrs,
        vec!["91.105.192.0/23", "2001:db8::/32"]
    );
    assert_eq!(normalized.doh_server, "dns.quad9.net");
    assert_eq!(normalized.mtu, 1400);

    let config = build_mobile_config(&[vless_fixture()], &options).unwrap();
    assert_eq!(config["inbounds"][0]["mtu"], 1400);
    assert_eq!(config["dns"]["servers"][1]["server"], "dns.quad9.net");
    assert_eq!(
        config["dns"]["rules"][0]["domain_suffix"],
        json!(["youtube.com", "patreon.com", "discord.gg"])
    );
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 6);
    assert_eq!(
        rules[3]["domain_suffix"],
        json!(["gosuslugi.ru", "github.com", "example.org"])
    );
    assert_eq!(
        rules[4]["domain_suffix"],
        json!(["youtube.com", "patreon.com", "discord.gg"])
    );
    assert_eq!(
        rules[5]["ip_cidr"],
        json!(["91.105.192.0/23", "2001:db8::/32"])
    );
    // Секреты/ссылко-подобные «домены» не попали в конфиг.
    let text = serde_json::to_string(&config).unwrap();
    assert!(!text.contains("11111111-1111"));
    assert!(!text.contains("crypt1"));
    assert!(!text.contains("user:pass"));
}

#[test]
fn domain_and_cidr_limits_are_enforced() {
    let many: Vec<String> = (0..250).map(|i| format!("sub{i}.example.com")).collect();
    let options = MobileOptions {
        direct_domains: many.clone(),
        proxy_domains: many.clone(),
        custom_proxy_domains: vec!["extra.example.org".into()],
        ..MobileOptions::default()
    };
    let normalized = normalized_options(&options).unwrap();
    assert_eq!(normalized.direct_domains.len(), 200);
    assert_eq!(normalized.direct_domains[0], "sub0.example.com");
    assert_eq!(normalized.direct_domains[199], "sub199.example.com");
    assert_eq!(normalized.proxy_domains.len(), 200);
    assert!(!normalized
        .proxy_domains
        .contains(&"extra.example.org".to_owned()));
    let config = build_mobile_config(&[vless_fixture()], &options).unwrap();
    assert_eq!(
        config["route"]["rules"][3]["domain_suffix"]
            .as_array()
            .unwrap()
            .len(),
        200
    );
    assert_eq!(
        config["route"]["rules"][4]["domain_suffix"]
            .as_array()
            .unwrap()
            .len(),
        200
    );
}

#[test]
fn options_json_defaults_override_and_validation() {
    let defaults: MobileOptions = serde_json::from_str("{}").unwrap();
    assert_eq!(defaults, MobileOptions::default());
    assert_eq!(defaults.doh_server, "dns.google");
    assert_eq!(defaults.mtu, 1500);
    assert_eq!(defaults.telegram_cidrs.len(), TELEGRAM_CIDRS.len());

    let parsed: MobileOptions = serde_json::from_str(
        r#"{
            "direct_domains": ["example.org"],
            "proxy_domains": ["foo.example"],
            "custom_proxy_domains": ["bar.example"],
            "doh_server": "https://dns.quad9.net/dns-query",
            "mtu": 1400,
            "telegram_cidrs": [],
            "unknown_future_field": true
        }"#,
    )
    .unwrap();
    assert_eq!(parsed.direct_domains, vec!["example.org"]);
    assert_eq!(parsed.proxy_domains, vec!["foo.example"]);
    assert_eq!(parsed.custom_proxy_domains, vec!["bar.example"]);
    assert_eq!(parsed.doh_server, "https://dns.quad9.net/dns-query");
    assert_eq!(parsed.mtu, 1400);
    assert!(parsed.telegram_cidrs.is_empty());
    let normalized = normalized_options(&parsed).unwrap();
    assert_eq!(normalized.proxy_domains, vec!["foo.example", "bar.example"]);
    assert!(normalized.telegram_cidrs.is_empty());
    assert!(normalized.direct_domains == vec!["example.org"]);

    let nulls: MobileOptions =
        serde_json::from_str(r#"{"direct_domains":null,"doh_server":null,"mtu":null}"#).unwrap();
    assert_eq!(nulls, MobileOptions::default());

    // Явно пустые списки отключают правила direct/proxy/telegram.
    let empty = MobileOptions {
        direct_domains: Vec::new(),
        proxy_domains: Vec::new(),
        telegram_cidrs: Vec::new(),
        custom_proxy_domains: Vec::new(),
        ..MobileOptions::default()
    };
    let config = build_mobile_config(&[vless_fixture()], &empty).unwrap();
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0], json!({"action": "sniff"}));
    assert_eq!(rules[1], json!({"protocol": "dns", "action": "hijack-dns"}));
    assert_eq!(rules[2]["ip_is_private"], true);
    assert_eq!(config["dns"]["rules"], json!([]));

    // Некорректный DoH/MTU → ошибка.
    let bad_doh = MobileOptions {
        doh_server: "https://user:pass@dns.example/".into(),
        ..MobileOptions::default()
    };
    assert_eq!(
        normalized_options(&bad_doh),
        Err(MobileError::InvalidDohServer)
    );
    let bad_doh = MobileOptions {
        doh_server: "dns..example".into(),
        ..MobileOptions::default()
    };
    assert_eq!(
        normalized_options(&bad_doh),
        Err(MobileError::InvalidDohServer)
    );
    let bad_mtu = MobileOptions {
        mtu: 100,
        ..MobileOptions::default()
    };
    assert!(matches!(
        normalized_options(&bad_mtu),
        Err(MobileError::InvalidMtu {
            min: 576,
            max: 9000
        })
    ));
    let bad_mtu = MobileOptions {
        mtu: 0,
        ..MobileOptions::default()
    };
    assert!(matches!(
        build_mobile_config(&[vless_fixture()], &bad_mtu),
        Err(MobileError::InvalidMtu { .. })
    ));
}

#[test]
fn empty_or_invalid_servers_are_rejected() {
    assert_eq!(
        build_mobile_config(&[], &MobileOptions::default()),
        Err(MobileError::NoServers)
    );
    assert_eq!(
        build_config_from_json(r#"{"servers":[]}"#),
        Err(MobileError::NoServers)
    );
    assert_eq!(
        build_config_from_json("{}"),
        Err(MobileError::MissingField { field: "servers" })
    );
    assert_eq!(
        build_config_from_json(r#"{"servers":"nope"}"#),
        Err(MobileError::InvalidServers)
    );
    assert_eq!(
        build_config_from_json(r#"{"servers":[{"protocol":"vless"}]}"#),
        Err(MobileError::InvalidServers)
    );
    assert_eq!(
        build_config_from_json("not json"),
        Err(MobileError::InvalidRequest)
    );
    assert!(matches!(
        build_config_from_json(&format!(
            r#"{{"servers":[{}],"options":{{"mtu":10}}}}"#,
            serde_json::to_string(&vless_fixture()).unwrap()
        )),
        Err(MobileError::InvalidMtu { .. })
    ));
    let ok = build_config_from_json(&format!(
        r#"{{"servers":[{}],"options":{{"mtu":1400}}}}"#,
        serde_json::to_string(&vless_fixture()).unwrap()
    ))
    .unwrap();
    assert_eq!(ok["inbounds"][0]["mtu"], 1400);
}

#[test]
fn parse_links_and_singbox_json() {
    let input = json!({
        "links": [
            VLESS_LINK,
            "tuic://user:pass@t.example:443#T"
        ]
    });
    let result = parse_subscription_json(&input.to_string());
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["view"]["source_kind"], "links");
    assert_eq!(result["view"]["servers_count"], 1);
    assert_eq!(result["view"]["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(result["servers"][0]["protocol"], "vless");
    assert_eq!(result["servers"][0]["uuid"], VLESS_UUID);
    let view_text = result["view"].to_string();
    assert!(
        !view_text.contains(VLESS_UUID),
        "view не должен содержать секрет"
    );

    let singbox = json!({
        "singbox_json": {
            "outbounds": [
                {"type": "vless", "tag": "sb-1", "server": "v.example", "server_port": 443,
                 "uuid": "77777777-7777-7777-7777-777777777777",
                 "tls": {"enabled": true, "server_name": "v.example"}},
                {"type": "direct", "tag": "direct"},
                {"type": "wireguard", "tag": "wg-old", "server": "x"}
            ]
        }
    });
    let parsed = parse_subscription_json(&singbox.to_string());
    assert_eq!(parsed["ok"], true, "{parsed}");
    assert_eq!(parsed["view"]["source_kind"], "sing_box_json");
    assert_eq!(parsed["servers"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["servers"][0]["protocol"], "vless");
    assert_eq!(parsed["view"]["skipped"].as_array().unwrap().len(), 1);

    // Строковая форма singbox_json тоже принимается.
    let singbox_str = json!({
        "singbox_json": "{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\",\"server\":\"t.example\",\"server_port\":443,\"password\":\"pw\"}]}"
    });
    let parsed = parse_subscription_json(&singbox_str.to_string());
    assert_eq!(parsed["ok"], true, "{parsed}");
    assert_eq!(parsed["servers"][0]["protocol"], "trojan");

    // Ошибки links/singbox_json.
    let empty_links = parse_subscription_json(r#"{"links":[]}"#);
    assert_eq!(empty_links["ok"], false);
    assert!(empty_links["error"].as_str().unwrap().contains("Пустой"));
    let bad_links = parse_subscription_json(r#"{"links":[1]}"#);
    assert_eq!(bad_links["ok"], false);
    let bad_singbox = parse_subscription_json(r#"{"singbox_json":{"outbounds":"nope"}}"#);
    assert_eq!(bad_singbox["ok"], false);
}

#[test]
fn parse_response_with_base64_body_and_headers() {
    let body = base64_standard(VLESS_LINK.as_bytes());
    let input = json!({
        "response": {
            "url": "https://sub.example.com/token?secret=TOPSECRET",
            "status": 200,
            "headers": {
                "Profile-Title": "My Provider",
                "Profile-Update-Interval": "12",
                "Subscription-Userinfo": "upload=10; download=20; total=1000; expire=1800000000"
            },
            "body": body,
            "updated_at": "2026-12-31T00:00:00Z"
        }
    });
    let result = parse_subscription_json(&input.to_string());
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["view"]["display_name"], "My Provider");
    assert_eq!(result["view"]["source_kind"], "subscription_url");
    assert_eq!(result["view"]["source_url"], Value::Null);
    assert!(result["view"].get("source_url").is_none());
    assert_eq!(
        result["view"]["masked_source"],
        "https://sub.example.com/••••"
    );
    assert_eq!(result["view"]["servers_count"], 1);
    assert_eq!(result["view"]["userinfo"]["total"], 1000);
    assert_eq!(result["view"]["update_interval_hours"], 12);
    assert_eq!(result["view"]["updated_at"], "2026-12-31T00:00:00Z");
    assert_eq!(result["servers"][0]["protocol"], "vless");
    assert_eq!(result["servers"][0]["server"], "example.com");
    assert_eq!(result["servers"][0]["uuid"], VLESS_UUID);
    let view_text = result["view"].to_string();
    for secret in [VLESS_UUID, "TOPSECRET", "sub.example.com/token"] {
        assert!(
            !view_text.contains(secret),
            "view утёк {secret}: {view_text}"
        );
    }

    // Plain-тело (не base64) и отсутствие заголовков.
    let plain = json!({
        "response": {
            "url": "https://sub.example.com/sub",
            "status": 200,
            "headers": {},
            "body": VLESS_LINK
        }
    });
    let plain_result = parse_subscription_json(&plain.to_string());
    assert_eq!(plain_result["ok"], true, "{plain_result}");
    assert_eq!(plain_result["view"]["display_name"], "Подписка");
    assert_eq!(plain_result["servers"].as_array().unwrap().len(), 1);
    // Повторная сборка конфига из полученных серверов работает.
    let servers: Vec<ProxyServer> =
        serde_json::from_value(plain_result["servers"].clone()).unwrap();
    let config = build_mobile_config(&servers, &MobileOptions::default()).unwrap();
    assert_eq!(config["outbounds"][0]["uuid"], VLESS_UUID);
}

#[test]
fn parse_incy_key_decode_and_response() {
    // Только ключ → декодирование без сети.
    let decoded = parse_subscription_json(&json!({"incy_key": CRYPT1_VECTOR}).to_string());
    assert_eq!(decoded["ok"], true, "{decoded}");
    assert_eq!(decoded["kind"], "crypt1");
    assert_eq!(decoded["url"], "https://sub.example.com/test-vector");
    assert_eq!(decoded["name"], Value::Null);
    assert_eq!(decoded["masked"], "incy://crypt1/••••");
    assert_eq!(
        decode_incy(CRYPT1_VECTOR)["url"],
        "https://sub.example.com/test-vector"
    );
    assert_eq!(
        decode_incy(&format!("{{\"incy_key\":\"{CRYPT1_VECTOR}\"}}"))["kind"],
        "crypt1"
    );
    assert!(matches!(
        decode_incy_link(CRYPT1_VECTOR),
        Ok(IncyLink::Crypt1(_))
    ));

    // incy_key + заранее скачанный ответ (base64) с заголовками.
    let body = base64_standard(VLESS_LINK.as_bytes());
    let input = json!({
        "incy_key": CRYPT1_VECTOR,
        "response": {
            "url": "https://ignored.example/should-not-be-used",
            "status": 200,
            "headers": {"profile-title": "Incy Provider"},
            "body": body
        }
    });
    let result = parse_subscription_json(&input.to_string());
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["view"]["source_kind"], "crypt1");
    assert_eq!(result["view"]["imported_via_crypt1"], true);
    assert_eq!(result["view"]["masked_source"], "incy://crypt1/••••");
    assert_eq!(result["view"]["display_name"], "Incy Provider");
    assert_eq!(result["view"]["servers_count"], 1);
    assert_eq!(result["servers"][0]["uuid"], VLESS_UUID);
    let view_text = result["view"].to_string();
    assert!(!view_text.contains(VLESS_UUID));
    assert!(!view_text.contains("AAECAwQFBgcICQoL"));
    assert!(!view_text.contains("ignored.example"));

    // response.url = incy://crypt1/... (без отдельного incy_key) тоже работает.
    let via_url = json!({
        "response": {
            "url": CRYPT1_VECTOR,
            "status": 200,
            "headers": {},
            "body": VLESS_LINK
        }
    });
    let via_url_result = parse_subscription_json(&via_url.to_string());
    assert_eq!(via_url_result["ok"], true, "{via_url_result}");
    assert_eq!(via_url_result["view"]["source_kind"], "crypt1");
    assert_eq!(
        via_url_result["view"]["masked_source"],
        "incy://crypt1/••••"
    );
}

#[test]
fn parse_errors_never_leak_secrets() {
    let cases = [
        "not json".to_owned(),
        r#"{"incy_key":"incy://crypt1/AAAA"}"#.to_owned(),
        json!({"incy_key": CRYPT1_VECTOR, "response": {"status": 200, "body": ""}}).to_string(),
        json!({"response": {"url": "http://insecure.example/token", "status": 200, "body": ""}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 404, "body": ""}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 200, "headers": {}, "body": "vless://11111111-2222-3333-4444-555555555555@bad"}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 200, "body": "aGVsbG8="}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 401, "body": ""}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 200, "headers": {"profile-title": "T"}, "body": "   "}}).to_string(),
        json!({"response": {"url": "https://sub.example.com/x", "status": 500, "body": "x"}}).to_string(),
        json!({"links": ["tuic://u:p@secret.example:443#S"]}).to_string(),
        json!({"singbox_json": {"outbounds": [{"type": "vless", "server": "x"}]}}).to_string(),
    ];
    for input in &cases {
        let result = parse_subscription_json(input);
        assert_eq!(
            result["ok"], false,
            "ожидалась ошибка для {input}: {result}"
        );
        let error = result["error"].as_str().expect("error string");
        assert!(!error.is_empty());
        for fragment in [
            VLESS_UUID,
            "11111111-2222-3333-4444-555555555555",
            "AAECAwQFBgcICQoL",
            "incy://crypt1/",
            "https://sub.example.com",
            "sub.example.com/token",
            "u:p@secret.example",
            "secret.example",
        ] {
            assert!(
                !error.contains(fragment),
                "ошибка утекла {fragment}: {error}"
            );
        }
    }

    // Неизвестное/пустое тело запроса.
    let missing = parse_subscription_json(r#"{"unknown":1}"#);
    assert_eq!(missing["ok"], false);
    let not_object = parse_subscription_json("[1,2,3]");
    assert_eq!(not_object["ok"], false);
    let bad_scalar = parse_subscription_json(r#"{"incy_key":123}"#);
    assert_eq!(bad_scalar["ok"], false);
    let bad_response = parse_subscription_json(r#"{"response":"nope"}"#);
    assert_eq!(bad_response["ok"], false);
    let bad_headers = parse_subscription_json(
        r#"{"response":{"url":"https://sub.example.com/","status":200,"headers":[],"body":""}}"#,
    );
    assert_eq!(bad_headers["ok"], false);
    let bad_status = parse_subscription_json(
        r#"{"response":{"url":"https://sub.example.com/","status":70000,"body":""}}"#,
    );
    assert_eq!(bad_status["ok"], false);
    let bad_body = parse_subscription_json(
        r#"{"response":{"url":"https://sub.example.com/","status":200,"body":123}}"#,
    );
    assert_eq!(bad_body["ok"], false);
    // Ошибки сборки конфига не отражают секреты из servers.
    let bad_build = perehod_mobile_core::build_config_response(&format!(
        r#"{{"servers":[{{"protocol":"vless","uuid":"{VLESS_UUID}"}}]}}"#
    ));
    assert_eq!(bad_build["ok"], false);
    let error = bad_build["error"].as_str().unwrap();
    assert!(!error.contains(VLESS_UUID), "{error}");
}

#[test]
fn subscribe_links_and_crypt1_consistent_with_core_import() {
    // Те же фикстуры через core::import_subscription дают те же серверы.
    struct NoFetch;
    impl perehod_core::subscription::SubscriptionFetcher for NoFetch {
        fn fetch(
            &mut self,
            _url: &str,
        ) -> Result<
            perehod_core::subscription::SubscriptionHttpResponse,
            perehod_common::SubscriptionError,
        > {
            panic!("сеть не должна вызываться")
        }
    }
    let links = vec![VLESS_LINK.to_owned()];
    let core_result =
        import_subscription(&SubscriptionInput::Links(links.clone()), &mut NoFetch, None).unwrap();
    let mobile = parse_subscription_json(&json!({"links": links}).to_string());
    assert_eq!(mobile["view"]["view_id"], Value::Null);
    assert_eq!(mobile["view"]["id"], core_result.view.id);
    assert_eq!(mobile["view"]["servers_count"], core_result.servers.len());
    assert_eq!(
        mobile["servers"],
        serde_json::to_value(&core_result.servers).unwrap()
    );

    // Прямая сборка из серверов с кастомными опциями ровно как в шаблоне.
    let options = MobileOptions {
        custom_proxy_domains: vec!["patreon.com".into()],
        ..MobileOptions::default()
    };
    let config = build_mobile_config(&core_result.servers, &options).unwrap();
    let proxy = config["route"]["rules"][4]["domain_suffix"]
        .as_array()
        .unwrap();
    assert!(proxy.iter().any(|value| value == "patreon.com"));
    assert_eq!(
        config["dns"]["rules"][0]["domain_suffix"],
        config["route"]["rules"][4]["domain_suffix"]
    );
}

#[test]
fn redaction_hides_links_uuids_and_payloads() {
    let text =
        format!("sub вставил {CRYPT1_VECTOR} и {VLESS_LINK} uuid={VLESS_UUID} password=hunter2");
    let redacted = perehod_mobile_core::redact_text_safe(&text);
    for secret in [VLESS_UUID, "AAECAwQFBgcICQoL", "hunter2"] {
        assert!(!redacted.contains(secret), "не скрыто {secret}: {redacted}");
    }
    assert!(redacted.contains("••••"), "{redacted}");
}

unsafe fn take_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "FFI вернул NULL");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("UTF-8")
        .to_owned();
    unsafe { perehod_mobile_core::ffi::perehod_mobile_free_string(ptr) };
    text
}

#[test]
fn c_abi_smoke_and_invalid_inputs() {
    use perehod_mobile_core::ffi::{
        perehod_mobile_build_config, perehod_mobile_decode_incy, perehod_mobile_free_string,
        perehod_mobile_parse_subscription, perehod_mobile_redact, perehod_mobile_version,
    };

    let version = unsafe { take_string(perehod_mobile_version()) };
    assert_eq!(version, env!("CARGO_PKG_VERSION"));

    // free(NULL) — no-op.
    unsafe { perehod_mobile_free_string(std::ptr::null_mut()) };

    let key = CString::new(CRYPT1_VECTOR).unwrap();
    let decoded: Value =
        serde_json::from_str(&unsafe { take_string(perehod_mobile_decode_incy(key.as_ptr())) })
            .unwrap();
    assert_eq!(decoded["ok"], true);
    assert_eq!(decoded["url"], "https://sub.example.com/test-vector");

    let parse_input = CString::new(json!({"response": {"url": "https://sub.example.com/x", "status": 200, "body": VLESS_LINK}}).to_string()).unwrap();
    let parsed: Value = serde_json::from_str(&unsafe {
        take_string(perehod_mobile_parse_subscription(parse_input.as_ptr()))
    })
    .unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["servers"][0]["protocol"], "vless");
    assert_eq!(parsed["servers"][0]["uuid"], VLESS_UUID);

    let build_input = CString::new(
        json!({
            "servers": [parsed["servers"][0].clone()],
            "options": {"proxy_domains": ["youtube.com"], "direct_domains": ["github.com"]}
        })
        .to_string(),
    )
    .unwrap();
    let built: Value = serde_json::from_str(&unsafe {
        take_string(perehod_mobile_build_config(build_input.as_ptr()))
    })
    .unwrap();
    assert_eq!(built["route"]["final"], "direct");
    assert_eq!(built["inbounds"][0]["type"], "tun");
    assert_eq!(built["outbounds"][0]["uuid"], VLESS_UUID);
    // Дефолтные telegram CIDR сохранены (поле absent → дефолт).
    assert!(built["route"]["rules"][5]["ip_cidr"].is_array());

    let redact_input = CString::new(format!("uuid={VLESS_UUID}")).unwrap();
    let redacted = unsafe { take_string(perehod_mobile_redact(redact_input.as_ptr())) };
    assert!(!redacted.contains(VLESS_UUID), "{redacted}");
    assert!(redacted.contains("••••"), "{redacted}");

    // NULL и не-UTF-8 входы → {"ok":false,"error":...} (redact — тоже JSON ошибки).
    for ptr in [
        perehod_mobile_decode_incy(std::ptr::null()),
        perehod_mobile_parse_subscription(std::ptr::null()),
        perehod_mobile_build_config(std::ptr::null()),
        perehod_mobile_redact(std::ptr::null()),
    ] {
        let value: Value = serde_json::from_str(&unsafe { take_string(ptr) }).unwrap();
        assert_eq!(value["ok"], false);
        assert!(!value["error"].as_str().unwrap().is_empty());
    }
    let bad_utf8 = [0xffu8, 0xfe, 0x00];
    let bad_ptr = bad_utf8.as_ptr() as *const c_char;
    for ptr in [
        perehod_mobile_decode_incy(bad_ptr),
        perehod_mobile_parse_subscription(bad_ptr),
        perehod_mobile_build_config(bad_ptr),
        perehod_mobile_redact(bad_ptr),
    ] {
        let value: Value = serde_json::from_str(&unsafe { take_string(ptr) }).unwrap();
        assert_eq!(value["ok"], false);
        assert!(value["error"].as_str().unwrap().contains("UTF-8"));
    }

    // Битый JSON/пустые серверы.
    let bad_json = CString::new("{not json").unwrap();
    let bad_parse: Value = serde_json::from_str(&unsafe {
        take_string(perehod_mobile_parse_subscription(bad_json.as_ptr()))
    })
    .unwrap();
    assert_eq!(bad_parse["ok"], false);
    let bad_build: Value = serde_json::from_str(&unsafe {
        take_string(perehod_mobile_build_config(bad_json.as_ptr()))
    })
    .unwrap();
    assert_eq!(bad_build["ok"], false);
    let empty_servers = CString::new(r#"{"servers":[]}"#).unwrap();
    let empty: Value = serde_json::from_str(&unsafe {
        take_string(perehod_mobile_build_config(empty_servers.as_ptr()))
    })
    .unwrap();
    assert_eq!(empty["ok"], false);
    assert!(empty["error"].as_str().unwrap().contains("нет серверов"));
}

#[test]
fn mobile_error_display_is_safe() {
    let options = MobileOptions {
        direct_domains: vec!["secret-token.example".into()],
        ..MobileOptions::default()
    };
    let error = build_mobile_config(&[], &options).unwrap_err();
    assert!(!error.to_string().contains("secret-token"));
    let bad_doh = MobileOptions {
        doh_server: "https://user:verysecret@dns.example/".into(),
        ..MobileOptions::default()
    };
    let error = normalized_options(&bad_doh).unwrap_err();
    assert!(!error.to_string().contains("verysecret"));
    assert!(!error.to_string().contains("user"));
}

#[test]
fn mobile_config_passes_singbox_check_when_available() {
    let Ok(exe) = std::env::var("PEREHOD_SINGBOX_EXE") else {
        return;
    };
    let vless = vless_fixture();
    let priv_key = base64_standard(&[1u8; 32]);
    let pub_key = base64_standard(&[2u8; 32]);
    let wg_conf = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = wg.example:51820\n"
    );
    let wg = parse_wireguard_conf(&wg_conf).unwrap();
    let config = build_mobile_config(&[vless, wg], &MobileOptions::default()).unwrap();
    let path =
        std::env::temp_dir().join(format!("perehod-mobile-check-{}.json", std::process::id()));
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
