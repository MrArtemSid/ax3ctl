use super::*;
use std::collections::BTreeSet;

const UCI: &str = "/etc/config/ax3ctl";
const MASK: &str = "@keep";
type Result<T> = std::result::Result<T, &'static str>;

pub fn active_provider(cfg: &Value, name: &Value) -> bool {
    name.as_str()
        .and_then(|s| s.split_once('/'))
        .is_some_and(|(tag, node)| {
            !node.is_empty()
                && cfg["providers"]
                    .as_array()
                    .is_some_and(|ps| ps.iter().any(|p| p["tag"] == tag))
        })
}

fn masked(c: &Value) -> Result<Value> {
    let mut view = json!({"dns":c["dns"],"providers":c["providers"],"route":c["route"]});
    for key in ["/providers", "/route/rule_set"] {
        for item in view
            .pointer_mut(key)
            .and_then(Value::as_array_mut)
            .ok_or("schema")?
        {
            if item.get("url").is_some() {
                item["url"] = json!(MASK);
            }
        }
    }
    Ok(view)
}

fn fields(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}
fn restore_urls(d: &mut Value, c: &Value, key: &str) -> Result<Vec<String>> {
    let old = c.pointer(key).and_then(Value::as_array).ok_or("schema")?;
    let items = d
        .pointer_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or("schema")?;
    let mut tags = Vec::new();
    for obj in items {
        let tag = obj["tag"].as_str().ok_or("tag")?.to_owned();
        if tag.is_empty()
            || tag.len() > 96
            || tag.contains(['/', '\\'])
            || tag.chars().any(char::is_control)
            || tags.contains(&tag)
        {
            return Err("tag");
        }
        let prev = old.iter().find(|x| x["tag"] == tag);
        if obj["url"] == MASK {
            obj["url"] = prev.and_then(|p| p.get("url")).ok_or("url")?.clone();
        }
        if obj["type"] == "remote" {
            if !obj["url"].as_str().is_some_and(|s| {
                s.starts_with("https://") && s.len() > 8 && !s.chars().any(char::is_whitespace)
            }) {
                return Err("url");
            }
        } else if key == "/providers" || obj["type"] != "inline" {
            return Err("schema");
        }
        if key == "/providers" {
            if !fields(
                obj,
                &[
                    "type",
                    "tag",
                    "url",
                    "update_interval",
                    "download_detour",
                    "override_dialer_options",
                    "remove_emojis",
                    "include",
                    "exclude",
                ],
            ) || obj["download_detour"] != "direct-out"
                || obj["override_dialer_options"] != json!({"detour":"direct-out"})
            {
                return Err("provider");
            }
        } else if !fields(
            obj,
            &[
                "type",
                "tag",
                "url",
                "update_interval",
                "format",
                "http_client",
                "rules",
            ],
        ) || (obj["type"] == "remote"
            && (!fields(&obj["http_client"], &["version", "detour"])
                || obj["http_client"]["detour"] != "direct-out"))
        {
            return Err("ruleset");
        }
        tags.push(tag);
    }
    Ok(tags)
}
fn merge(c: &Value, mut d: Value) -> Result<Value> {
    if !fields(&d, &["dns", "route", "providers"])
        || !d["dns"].is_object()
        || !d["route"].is_object()
    {
        return Err("schema");
    }
    let providers = restore_urls(&mut d, c, "/providers")?;
    if providers.is_empty() {
        return Err("provider");
    }
    let sets = restore_urls(&mut d, c, "/route/rule_set")?;
    let mut cfg = c.clone();
    for k in ["dns", "route", "providers"] {
        cfg[k] = d[k].take();
    }
    let group = cfg["outbounds"]
        .as_array_mut()
        .and_then(|v| v.iter_mut().find(|o| o["tag"] == "block-check"))
        .ok_or("provider")?;
    group["providers"] = if providers.len() == 1 {
        json!(providers[0])
    } else {
        json!(providers)
    };
    let rules = cfg["route"]["rules"].as_array().ok_or("route")?;
    if rules.len() < 2
        || rules[..2]
            != c["route"]["rules"]
                .as_array()
                .and_then(|r| r.get(..2))
                .ok_or("route")?[..]
    {
        return Err("route");
    }
    for r in rules {
        if let Some(s) = r.get("rule_set") {
            for x in s
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(std::slice::from_ref(s))
            {
                if !sets.iter().any(|t| x == t) {
                    return Err("ruleset");
                }
            }
        }
    }
    let servers = cfg["dns"]["servers"].as_array().ok_or("dns")?;
    let mut tags = BTreeSet::new();
    for s in servers {
        let allowed = match s["type"].as_str() {
            Some("quic" | "https" | "h3" | "tls" | "fallback") => s["tls"]["insecure"] != true,
            // Only the local https-dns-proxy, with no detour or other dial options.
            Some("tcp") => [5055, 5053].iter().any(|port| {
                *s == json!({
                    "type":"tcp", "tag":format!("he-local-{port}"),
                    "server":"127.0.0.1", "server_port":port
                })
            }),
            _ => false,
        };
        if !allowed
            || (s["detour"] == "warp-v4" && !has_warp(&cfg))
            || !tags.insert(s["tag"].as_str().ok_or("dns")?)
        {
            return Err("dns");
        }
    }
    let group = servers
        .iter()
        .find(|s| s["tag"] == "dns-remote" && s["type"] == "fallback")
        .ok_or("dns")?;
    let members = group["servers"].as_array().ok_or("dns")?;
    let local_pair = servers.len() == 3
        && members.len() == 2
        && ["he-local-5055", "he-local-5053"].iter().all(|tag| {
            members.iter().any(|m| m == *tag)
                && servers
                    .iter()
                    .any(|s| s["tag"] == *tag && s["type"] == "tcp")
        });
    if !local_pair
        && (!members.iter().all(|m| {
            servers
                .iter()
                .any(|s| s["tag"] == *m && s["type"] != "fallback")
        }) || !members.iter().any(|m| {
            servers
                .iter()
                .any(|s| s["tag"] == *m && s["type"] == "https")
        }))
    {
        return Err("dns");
    }
    if !valid(&cfg) {
        return Err("policy");
    }
    Ok(cfg)
}

pub(super) fn editable(c: &Value) -> bool {
    masked(c).and_then(|d| merge(c, d)).is_ok_and(|v| v == *c)
}

// Only the UCI grammar owned by AX3CTL, never a shell or a user-supplied path.
fn flag(s: &str) -> Result<bool> {
    let words: Vec<_> = s.split_whitespace().collect();
    match words.as_slice() {
        ["config", "ax3ctl", "'main'" | "main", "option", "enabled", v] => match *v {
            "1" | "'1'" => Ok(true),
            "0" | "'0'" => Ok(false),
            _ => Err("uci"),
        },
        _ => Err("uci"),
    }
}
fn revision(path: &str) -> Result<String> {
    let s = output("/usr/bin/sha256sum", &[path]);
    s.split_whitespace()
        .next()
        .filter(|s| valid_secret(s))
        .map(str::to_owned)
        .ok_or("read")
}
fn invoke(v: &Value, method: &str) -> Result<Value> {
    let path = match v["target"].as_str() {
        Some("ax3ctl") => UCI,
        Some("singbox") => CONFIG,
        _ => return Err("target"),
    };
    let _guard = acquire("/var/lock/ax3ctl-power.lock").ok_or("busy")?;
    let rev = revision(path)?;
    let raw = fs::read_to_string(path).map_err(|_| "read")?;
    if raw.len() > 49152 || revision(path)? != rev {
        return Err("stale");
    }
    let read = method == "editor_read";
    let apply = method == "editor_apply";
    if !read && v["revision"] != rev {
        return Err("stale");
    }
    let text = v["text"].as_str().unwrap_or_default();
    if text.len() > 49152 {
        return Err("size");
    }
    if path == UCI {
        let on = flag(&raw)?;
        if read {
            return Ok(json!({"ok":true,"revision":rev,"text":raw}));
        }
        let next = flag(text)?;
        if apply && on != next {
            power_locked(next).ok_or("power")?;
        }
        return Ok(json!({"ok":true,"revision":revision(path)?,"changed":on!=next}));
    }
    let c: Value = serde_json::from_str(&raw).map_err(|_| "read")?;
    if read {
        return Ok(
            json!({"ok":true,"revision":rev,"warp_configured":has_warp(&c),"text":serde_json::to_string_pretty(&masked(&c)?).map_err(|_|"read")?}),
        );
    }
    let cfg = merge(&c, serde_json::from_str(text).map_err(|_| "json")?)?;
    let changed = c != cfg;
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|_| "json")?;
    if bytes.len() > 49152 {
        return Err("size");
    }
    let mut child = Command::new("/usr/bin/setsid")
        .args([
            "/usr/libexec/ax3ctl-apply",
            if apply && changed { "apply" } else { "check" },
            &rev,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "check")?;
    let wrote = child.stdin.take().ok_or("check")?.write_all(&bytes);
    let result = child.wait().map_err(|_| "check")?;
    match result.code() {
        Some(0) if wrote.is_ok() => (),
        Some(3) => return Err("stale"),
        Some(4) => return Err("rollback"),
        Some(5) => return Err("recovery"),
        Some(6) => return Err("busy"),
        _ => return Err("check"),
    }
    if apply && read_json(CONFIG).as_ref() != Some(&cfg) {
        return Err("readback");
    }
    Ok(json!({"ok":true,"revision":revision(path)?,"changed":changed}))
}
pub fn rpc(method: &str) -> Value {
    let mut input = String::new();
    if io::stdin()
        .lock()
        .take(131073)
        .read_line(&mut input)
        .is_err()
        || input.len() > 131072
    {
        return json!({"ok":false,"error":"size"});
    }
    serde_json::from_str::<Value>(&input)
        .map_err(|_| "json")
        .and_then(|v| invoke(&v, method))
        .unwrap_or_else(|e| json!({"ok":false,"error":e}))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn conf() -> Value {
        let mut c = json!({"experimental":{"clash_api":{"external_controller":API,"secret":"a".repeat(64)},"cache_file":{"path":"/etc/ax3ctl/cache.db"}},
            "inbounds":[{"type":"tproxy","listen_port":12346,"listen":"::"},{"tag":"dns-in","type":"direct","listen":"::","listen_port":5354}],
            "providers":[{"type":"remote","tag":"sub","url":"https://example.org/private","download_detour":"direct-out","override_dialer_options":{"detour":"direct-out"}}],
            "dns":{"final":"dns-remote","servers":[{"tag":"doh","type":"https"},{"tag":"dns-remote","type":"fallback","servers":["doh"]}]},
            "route":{"rules":[{"inbound":"dns-in","action":"hijack-dns"},{"port":53,"action":"hijack-dns"}],"rule_set":[{"type":"remote","tag":"r","url":"https://example.org/secret.srs","http_client":{"detour":"direct-out"}}]},
            "outbounds":[{"tag":"warp-v4","type":"direct"},{"tag":"blocked-out","type":"block"},{"tag":"block-check","type":"urltest","outbounds":["blocked-out"],"providers":"sub"}]});
        for t in SERVICES {
            c["outbounds"].as_array_mut().unwrap().push(
                json!({"tag":t,"type":"selector","outbounds":choices(t),"default":choices(t)[0]}),
            );
            c["route"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({"outbound":t,"rule_set":"r"}));
        }
        c
    }
    #[test]
    fn private_roundtrip() {
        let c = conf();
        let d = masked(&c).unwrap();
        for s in ["secret", "private", "https://", "clash_api", "experimental"] {
            assert!(!d.to_string().contains(s));
        }
        assert_eq!(merge(&c, d).unwrap(), c);
    }
    #[test]
    fn preserve_protected_sections() {
        let c = conf();
        let d = masked(&c).unwrap();
        for (ptr, v) in [
            ("/providers/0/tag", json!("other")),
            ("/providers/0/url", json!("file:///bad")),
            ("/route/rule_set/0/tag", json!("unknown")),
            ("/route/rules/0/action", json!("reject")),
            ("/dns/servers/1/servers", json!(["missing"])),
        ] {
            let mut x = d.clone();
            *x.pointer_mut(ptr).unwrap() = v;
            assert!(merge(&c, x).is_err());
        }
        let mut x = d;
        x["experimental"] = json!({});
        assert!(merge(&c, x).is_err());
    }
    #[test]
    fn add_source_and_doq() {
        let c = conf();
        let mut d = masked(&c).unwrap();
        let mut p = d["providers"][0].clone();
        p["tag"] = json!("extra");
        p["url"] = json!("https://example.net/sub");
        d["providers"].as_array_mut().unwrap().push(p);
        d["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"q","type":"quic"}));
        d["dns"]["servers"][1]["servers"] = json!(["q", "doh"]);
        let result = merge(&c, d.clone()).unwrap();
        assert_eq!(
            result["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["tag"] == "block-check")
                .unwrap()["providers"],
            json!(["sub", "extra"])
        );
        assert!(active_provider(&result, &json!("extra/node")));
        assert!(!active_provider(&result, &json!("Compatible")));
        d["dns"]["servers"][2]["tls"] = json!({"insecure":true});
        assert!(merge(&c, d).is_err());
    }
    #[test]
    fn single_local_proxy_requires_exact_endpoint_and_doh_fallback() {
        let c = conf();
        let mut d = masked(&c).unwrap();
        let servers = &mut d["dns"]["servers"];
        servers.as_array_mut().unwrap().push(json!({
            "type":"tcp", "tag":"he-local-5055", "server":"127.0.0.1", "server_port":5055
        }));
        servers[1]["servers"] = json!(["he-local-5055", "doh"]);
        let result = merge(&c, d.clone()).unwrap();
        assert_eq!(masked(&result).unwrap(), d);

        for (key, value) in [
            ("type", json!("udp")),
            ("server", json!("127.0.0.2")),
            ("server", json!("192.0.2.1")),
            ("server_port", json!(53)),
            ("server_port", json!("5055")),
            ("detour", json!("direct-out")),
            ("bind_interface", json!("lo")),
        ] {
            let mut bad = d.clone();
            bad["dns"]["servers"][2][key] = value;
            assert_eq!(merge(&c, bad), Err("dns"), "{key}");
        }
        d["dns"]["servers"][1]["servers"] = json!(["he-local-5055"]);
        assert_eq!(merge(&c, d.clone()), Err("dns"));
        d["dns"]["servers"][2]["tag"] = json!("other");
        d["dns"]["servers"][1]["servers"] = json!(["other", "doh"]);
        assert_eq!(merge(&c, d), Err("dns"));
    }
    #[test]
    fn local_proxy_pair_without_external_dns() {
        let c = conf();
        let mut d = masked(&c).unwrap();
        d["dns"]["servers"] = json!([
            {"type":"tcp","tag":"he-local-5055","server":"127.0.0.1","server_port":5055},
            {"type":"tcp","tag":"he-local-5053","server":"127.0.0.1","server_port":5053},
            {"type":"fallback","tag":"dns-remote","servers":["he-local-5055","he-local-5053"]}
        ]);
        assert_eq!(masked(&merge(&c, d.clone()).unwrap()).unwrap(), d);
        for (key, val) in [
            ("server_port", json!(5055)),
            ("detour", json!("warp-v4")),
            ("server", json!("127.0.0.2")),
        ] {
            let mut bad = d.clone();
            bad["dns"]["servers"][1][key] = val;
            assert_eq!(merge(&c, bad), Err("dns"));
        }
        d["dns"]["servers"][2]["servers"] = json!(["he-local-5053", "he-local-5053"]);
        assert_eq!(merge(&c, d), Err("dns"));
    }
    #[test]
    fn only_known_uci() {
        assert_eq!(flag("config ax3ctl 'main'\n option enabled '0'"), Ok(false));
        assert_eq!(flag("config ax3ctl main\noption enabled 1"), Ok(true));
        assert!(flag("config ax3ctl main option enabled 1; reboot").is_err());
        assert!(invoke(&json!({"target":"/etc/passwd"}), "editor_read").is_err());
    }
}
