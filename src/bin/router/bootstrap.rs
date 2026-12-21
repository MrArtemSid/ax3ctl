use super::{json, Value};

// Accept ASCII HTTPS endpoints, not userinfo, fragments or unescaped input.
// Keep the original URL intact: a subscription may carry a signed query.
fn subscription(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let port = if let Some(ip) = authority.strip_prefix('[') {
        let (ip, tail) = ip.split_once(']')?;
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        tail
    } else {
        let (host, tail) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            host.parse::<std::net::Ipv4Addr>().ok()?;
        } else if host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        tail
    };
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) || digits.parse::<u16>().ok()? == 0 {
            return None;
        }
    }
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next()?.is_ascii_hexdigit() || !bytes.next()?.is_ascii_hexdigit() {
                return None;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return None;
        }
    }
    Some(url)
}

pub(super) fn profile(url: &str) -> Option<Value> {
    let url = subscription(url)?;
    let mut outbounds = vec![
        json!({"type": "direct", "tag": "direct-out", "domain_resolver": "dns-remote"}),
        json!({"type": "block", "tag": "blocked-out"}),
        // A provider-only group can otherwise acquire a built-in direct exit at startup.
        json!({"type": "urltest", "tag": "block-check", "outbounds": ["blocked-out"], "providers": "sub"}),
    ];
    for tag in super::SERVICES {
        let exits = super::profile_choices(tag, false);
        outbounds.push(json!({
            "type": "selector", "tag": tag, "outbounds": exits, "default": exits.first()?
        }));
    }

    Some(json!({
        "log": {"level": "warn"},
        "experimental": {"cache_file": {"enabled": true, "store_subscriptions": true}},
        "inbounds": [
            {"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 12346},
            {"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 5354}
        ],
        "providers": [{
            "type": "remote", "tag": "sub", "url": url, "update_interval": "6h",
            "download_detour": "direct-out", "override_dialer_options": {"detour": "direct-out"}
        }],
        "outbounds": outbounds,
        "dns": {
            "final": "dns-remote", "reverse_mapping": true,
            "servers": [
                {"type": "https", "tag": "doh-cloudflare", "server": "1.1.1.1",
                 "tls": {"server_name": "cloudflare-dns.com"}},
                {"type": "https", "tag": "doh-google", "server": "8.8.8.8",
                 "tls": {"server_name": "dns.google"}},
                {"type": "fallback", "tag": "dns-remote", "servers": ["doh-cloudflare", "doh-google"]}
            ]
        },
        "route": {
            "default_domain_resolver": "dns-remote", "final": "direct-out", "rule_set": [],
            "rules": [
                {"inbound": "dns-in", "action": "hijack-dns"},
                {"port": 53, "action": "hijack-dns"},
                {"action": "sniff"},
                {"domain_suffix": ["youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com",
                    "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com"], "outbound": "svc-youtube"},
                {"domain_suffix": ["telegram.org", "telegram.me", "t.me", "telegra.ph", "telesco.pe"],
                    "outbound": "svc-telegram"},
                {"ip_cidr": ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
                    "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "2001:67c:4e8::/48",
                    "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:b28:f23c::/48"], "outbound": "svc-telegram"},
                {"domain_suffix": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"],
                    "outbound": "svc-discord"},
                {"domain": "api.github.com", "outbound": "svc-github-api"},
                {"domain_suffix": ["github.com", "githubusercontent.com", "githubassets.com"], "outbound": "svc-github"},
                {"domain_suffix": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
                    "anthropic.com", "claude.ai", "gemini.google.com", "generativelanguage.googleapis.com"],
                    "outbound": "svc-ai"}
            ]
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://sub.example.invalid:8443/path?key=a%2Bb&v=1";

    #[test]
    fn only_accept_unambiguous_https_subscriptions() {
        for bad in [
            "",
            "http://example.invalid",
            "https://",
            "https:///path",
            "https://?key",
            "https://sub..invalid/",
            "https://user@example.invalid",
            "https://[bad]/",
            "https://example.invalid:0/",
            "https://example.invalid:65536/",
            "https://example.invalid/ x",
            "https://example.invalid/\n",
            "https://example.invalid/%x",
            "https://example.invalid\\path",
            "https://example.invalid/#fragment",
        ] {
            assert!(profile(bad).is_none(), "{bad:?}");
        }
        assert!(profile("https://[2001:db8::1]:443/sub").is_some());
        assert!(profile("https://192.0.2.1/sub").is_some());
    }

    #[test]
    fn protected_selectors_have_no_direct_fallback() {
        let cfg = profile(URL).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let find = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        assert_eq!(find("blocked-out")["type"], "block");
        assert_eq!(find("block-check")["outbounds"], json!(["blocked-out"]));
        assert_eq!(find("block-check")["providers"], cfg["providers"][0]["tag"]);
        assert!(!outbounds.iter().any(|o| o["tag"] == "warp-v4"));
        for tag in crate::SERVICES {
            let expected = if tag == "svc-github-api" {
                json!(["direct-out", "block-check"])
            } else {
                json!(["block-check"])
            };
            assert_eq!(find(tag)["outbounds"], expected);
            assert_eq!(find(tag)["default"], expected[0]);
        }
    }

    #[test]
    fn dns_and_routes_do_not_need_a_subscription_download() {
        let cfg = profile(URL).unwrap();
        let dns = &cfg["dns"];
        assert_eq!(dns["reverse_mapping"], true);
        let servers = dns["servers"].as_array().unwrap();
        let fallback = servers.iter().find(|s| s["tag"] == dns["final"]).unwrap();
        let members = fallback["servers"].as_array().unwrap();
        assert!(members.len() >= 2);
        for tag in members {
            let doh = servers.iter().find(|s| s["tag"] == *tag).unwrap();
            assert_eq!(doh["type"], "https");
            assert!(doh["server"]
                .as_str()
                .unwrap()
                .parse::<std::net::IpAddr>()
                .is_ok());
            assert!(doh.get("detour").is_none());
        }
        let route = &cfg["route"];
        assert_eq!(route["rule_set"], json!([]));
        assert_eq!(route["final"], "direct-out");
        let rules = route["rules"].as_array().unwrap();
        assert_eq!(rules[0], json!({"inbound":"dns-in","action":"hijack-dns"}));
        assert_eq!(rules[1], json!({"port":53,"action":"hijack-dns"}));
        assert_eq!(rules[2]["action"], "sniff");
        let index = |tag: &str| rules.iter().position(|r| r["outbound"] == tag).unwrap();
        assert!(index("svc-github-api") < index("svc-github"));
        assert!(rules
            .iter()
            .any(|r| r["outbound"] == "svc-telegram" && r["ip_cidr"].is_array()));
    }

    #[test]
    fn subscription_is_preserved_and_api_is_supplied_by_caller() {
        let mut cfg = profile(URL).unwrap();
        let provider = &cfg["providers"][0];
        assert_eq!(provider["url"], URL);
        assert_eq!(provider["download_detour"], "direct-out");
        assert_eq!(
            provider["override_dialer_options"],
            json!({"detour":"direct-out"})
        );
        assert!(cfg["experimental"].get("clash_api").is_none());
        assert!(crate::api_config(&mut cfg, &"a".repeat(64)));
    }
}
