use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::process::{Command, ExitCode, Stdio};

#[path = "router/editor.rs"]
mod editor;
#[path = "router/hardware.rs"]
mod hardware;

const CONFIG: &str = "/etc/ax3ctl/config.json";
const API: &str = "127.0.0.1:19091";
const SERVICES: [&str; 6] = [
    "svc-youtube",
    "svc-telegram",
    "svc-discord",
    "svc-github",
    "svc-github-api",
    "svc-ai",
];
fn choices(tag: &str) -> &'static [&'static str] {
    match tag {
        "svc-github-api" => &["direct-out", "block-check", "warp-v4"],
        "svc-ai" => &["block-check"],
        "svc-youtube" | "svc-telegram" | "svc-discord" | "svc-github" => {
            &["block-check", "warp-v4"]
        }
        _ => &[],
    }
}
fn permitted(tag: &str, exit: &str) -> bool {
    choices(tag).contains(&exit)
}
fn valid_secret(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn api_config(c: &mut Value, secret: &str) -> bool {
    if !valid_secret(secret)
        || c.pointer("/experimental/cache_file/enabled") != Some(&Value::Bool(true))
        || c["experimental"]["cache_file"]["store_subscriptions"] != true
    {
        return false;
    }
    c["experimental"]["cache_file"]["path"] = json!("/etc/ax3ctl/cache.db");
    c["experimental"]["clash_api"] = json!({"external_controller":API,"secret":secret});
    true
}
fn read_json(path: &str) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}
fn valid(c: &Value) -> bool {
    let Some(o) = c["outbounds"].as_array() else {
        return false;
    };
    let Some(i) = c["inbounds"].as_array() else {
        return false;
    };
    let Some(r) = c["route"]["rules"].as_array() else {
        return false;
    };
    c["experimental"]["clash_api"]["external_controller"] == API
        && c["experimental"]["clash_api"]["secret"]
            .as_str()
            .is_some_and(valid_secret)
        && c["experimental"]["cache_file"]["path"] == "/etc/ax3ctl/cache.db"
        && c["dns"]["final"] == "dns-remote"
        && i.len() == 2
        && i.iter()
            .any(|b| b["type"] == "tproxy" && b["listen_port"] == 12346 && b["listen"] == "::")
        && i.iter()
            .any(|b| b["tag"] == "dns-in" && b["listen_port"] == 5354 && b["listen"] == "::")
        && o.iter().any(|b| {
            b["tag"] == "block-check"
                && b["type"] == "urltest"
                && (b["outbounds"] == "blocked-out" || b["outbounds"] == json!(["blocked-out"]))
        })
        && SERVICES.iter().all(|&tag| {
            o.iter().any(|b| {
                b["tag"] == tag
                    && b["type"] == "selector"
                    && b["outbounds"] == json!(choices(tag))
                    && b["default"].as_str().is_some_and(|s| permitted(tag, s))
            }) && r.iter().any(|x| x["outbound"] == tag)
        })
}
// One-time import only. Never print the config or replace an existing one.
fn import(from: &str, to: &str) -> Option<()> {
    let mut cfg = read_json(from)?;
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    let secret: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if !api_config(&mut cfg, &secret) || !valid(&cfg) {
        return None;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .ok()?;
    serde_json::to_writer_pretty(&mut f, &cfg).ok()?;
    f.sync_all().ok()
}
fn output(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default()
}
fn api(token: &str, tag: &str, exit: Option<&str>) -> Option<Value> {
    if !valid_secret(token) || (!SERVICES.contains(&tag) && tag != "block-check") {
        return None;
    }
    let mut curl = Command::new("/usr/bin/curl");
    curl.args([
        "-q",
        "-fs",
        "--noproxy",
        "*",
        "--max-time",
        "2",
        "--max-filesize",
        "131072",
        "-H",
        "@-",
    ]);
    if let Some(name) = exit {
        if !permitted(tag, name) {
            return None;
        }
        curl.args([
            "-X",
            "PUT",
            "-H",
            "Content-Type: application/json",
            "--data",
            &json!({"name":name}).to_string(),
        ]);
    }
    let mut child = curl
        .arg(format!("http://{API}/proxies/{tag}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = writeln!(child.stdin.take()?, "Authorization: Bearer {token}");
    let answer = child.wait_with_output().ok()?;
    sent.ok()?;
    if !answer.status.success() {
        return None;
    }
    if exit.is_some() {
        Some(Value::Null)
    } else {
        serde_json::from_slice(&answer.stdout).ok()
    }
}
fn token() -> Option<String> {
    let c = read_json(CONFIG)?;
    if !valid(&c) {
        return None;
    }
    Some(
        c["experimental"]["clash_api"]["secret"]
            .as_str()?
            .to_owned(),
    )
}
fn now(t: &str, tag: &str) -> Option<String> {
    let response = api(t, tag, None)?;
    let value = response["now"].as_str()?;
    permitted(tag, value).then(|| value.to_owned())
}
fn select(tag: &str, exit: &str) -> Option<()> {
    if !permitted(tag, exit) {
        return None;
    }
    let _power = acquire("/var/lock/ax3ctl-power.lock")?;
    let _lock = lock()?;
    if configured() != Some(true) {
        return None;
    }
    let t = token()?;
    if now(&t, tag)? != exit {
        api(&t, tag, Some(exit))?;
    }
    (now(&t, tag)? == exit).then_some(())
}
fn configured() -> Option<bool> {
    match output("/sbin/uci", &["-q", "get", "ax3ctl.main.enabled"]).trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}
fn lock() -> Option<File> {
    acquire("/var/lock/ax3ctl.lock")
}
fn acquire(path: &str) -> Option<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .mode(0o600)
        .write(true)
        .open(path)
        .ok()?;
    f.try_lock().ok()?;
    Some(f)
}
fn status() -> Value {
    let enabled = configured();
    let autostart = Command::new("/etc/init.d/ax3ctl")
        .arg("enabled")
        .output()
        .ok()
        .map(|o| o.status.success());
    let t = if enabled == Some(true) {
        token().unwrap_or_default()
    } else {
        String::new()
    };
    let sockets = output("/bin/netstat", &["-lntup"]);
    let listener = |port: &str| {
        ["tcp", "udp"].iter().all(|p| {
            sockets.lines().any(|l| {
                l.starts_with(p)
                    && l.contains("/sing-box")
                    && l.split_whitespace().nth(3) == Some(port)
            })
        })
    };
    let policy = ["-4", "-6"].iter().all(|f| {
        output("/sbin/ip", &[f, "rule"])
            .lines()
            .any(|l| l.starts_with("1025:") && l.contains("fwmark 0x80/0xff lookup 1081"))
            && output("/sbin/ip", &[f, "route", "show", "table", "1081"])
                .contains("local default dev lo")
    });
    let nft = output("/usr/sbin/nft", &["-s", "list", "table", "inet", "ax3ctl"]);
    let warp = |dev: &str| {
        output(
            "/sbin/ip",
            &["-6", "route", "get", "2606:4700:4700::1111", "oif", dev],
        )
        .contains(&format!("dev {dev} "))
    };
    let provider = api(&t, "block-check", None).is_some_and(|v| {
        read_json(CONFIG).is_some_and(|cfg| editor::active_provider(&cfg, &v["now"]))
    });
    let services: Vec<_> = SERVICES
        .iter()
        .map(|&tag| json!({"tag":tag,"now":now(&t,tag).unwrap_or_default(),"choices":choices(tag)}))
        .collect();
    let running = output(
        "/bin/ubus",
        &["call", "service", "list", r#"{"name":"ax3ctl"}"#],
    );
    let running = serde_json::from_str::<Value>(&running)
        .is_ok_and(|v| v["ax3ctl"]["instances"]["core"]["running"] == true);
    let intercepted = Command::new("/usr/sbin/nft")
        .args(["list", "tables"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|s| s == "table inet ax3ctl")
        });
    json!({"enabled":enabled, "autostart":autostart,"intercepted":intercepted,"running":running,"tproxy":policy && listener(":::12346") && nft.contains("tproxy to :12346"),"dns":listener(":::5354"),"bypass":nft.contains("0x00010000")&&output("/usr/sbin/nft",&["list","chain","inet","fw4","ax3_classify"]).contains("@ax3_bulk4"),"warp_nl":warp("am"),"warp_ru":warp("am_v6"),"provider":provider,"services":services})
}
fn start() -> Option<()> {
    if !valid(&read_json(CONFIG)?) {
        return None;
    }
    let _lock = lock()?;
    if !Command::new("/usr/libexec/ax3ctl-net")
        .arg("up")
        .status()
        .ok()?
        .success()
    {
        return None;
    }
    let _ = Command::new("/usr/bin/sing-box")
        .args(["-D", "/etc/ax3ctl", "run", "-c", CONFIG, "--disable-color"])
        .exec();
    None
}
fn power_request(v: &Value) -> Option<bool> {
    v.get("enabled")?.as_bool()
}
fn set_enabled(on: bool) -> Option<()> {
    let _power = acquire("/var/lock/ax3ctl-power.lock")?;
    power_locked(on)
}
fn power_locked(on: bool) -> Option<()> {
    if on && token().is_none() {
        return None;
    }
    let exit = Command::new("/usr/libexec/ax3ctl-power")
        .arg(if on { "1" } else { "0" })
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    (exit.success() && configured() == Some(on)).then_some(())
}
fn rpc_write(method: &str) -> bool {
    let mut input = String::new();
    if io::stdin().lock().take(2048).read_line(&mut input).is_err() {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(&input) else {
        return false;
    };
    if method == "set_enabled" {
        return power_request(&v).and_then(set_enabled).is_some();
    }
    match (v["tag"].as_str(), v["outbound"].as_str()) {
        (Some(t), Some(o)) => select(t, o).is_some(),
        _ => false,
    }
}
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => println!(
            "{}",
            json!({"status":{},"hardware":{},"select":{"tag":"","outbound":""},"set_enabled":{"enabled":false},
                "editor_read":{"target":""},"editor_check":{"target":"","revision":"","text":""},
                "editor_apply":{"target":"","revision":"","text":""}})
        ),
        ["call", "status"] | ["status"] => println!("{}", status()),
        ["call", "hardware"] => println!("{}", hardware::snapshot()),
        ["call", method @ ("editor_read" | "editor_check" | "editor_apply")] => {
            println!("{}", editor::rpc(method));
        }
        ["call", method @ ("select" | "set_enabled")] => {
            println!("{}", json!({"ok":rpc_write(method)}))
        }
        ["select", tag, exit] if select(tag, exit).is_some() => (),
        ["import", from, to] if import(from, to).is_some() => (),
        ["run"] => {
            start();
            return ExitCode::FAILURE;
        }
        _ => return ExitCode::FAILURE,
    }
    ExitCode::SUCCESS
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn power_requires_boolean() {
        for v in [
            json!({}),
            json!({"enabled":1}),
            json!({"enabled":"false"}),
            json!({"enabled":null}),
        ] {
            assert_eq!(power_request(&v), None);
        }
        for on in [true, false] {
            assert_eq!(power_request(&json!({"enabled":on})), Some(on));
        }
    }
    #[test]
    fn protected_exits() {
        assert!(permitted("svc-youtube", "warp-v4"));
        assert!(permitted("svc-github-api", "direct-out"));
        assert!(permitted("svc-ai", "block-check"));
        for (tag, exit) in [
            ("svc-ai", "direct-out"),
            ("svc-ai", "warp-v4"),
            ("svc-github", "direct-out"),
            ("svc-x", "block-check"),
            ("svc-youtube/..", "block-check"),
            ("svc-youtube", "warp-v4\n"),
        ] {
            assert!(!permitted(tag, exit));
        }
    }
    #[test]
    fn isolated_control_plane() {
        let mut cfg = json!({"experimental":{"clash_api":{"external_ui":"ui","secret":"old"},"cache_file":{"enabled":true,"path":"/etc/momo/cache.db","store_subscriptions":true}},"route":{"final":"direct-out"}});
        assert!(!api_config(&mut cfg, "short"));
        assert!(api_config(&mut cfg, &"a".repeat(64)));
        assert_eq!(
            cfg["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:19091"
        );
        assert_eq!(
            cfg["experimental"]["cache_file"]["path"],
            "/etc/ax3ctl/cache.db"
        );
        assert!(cfg["experimental"]["clash_api"]
            .get("external_ui")
            .is_none());
        assert_eq!(cfg["route"]["final"], "direct-out");
    }
}
