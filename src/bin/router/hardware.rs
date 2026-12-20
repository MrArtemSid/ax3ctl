use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::process::Command;

// Reuse a single line even on large conntrack tables. Never report partial counts.
fn scan(mut input: impl BufRead, mut visit: impl FnMut(&str)) -> Option<()> {
    let mut line = String::new();
    while input.read_line(&mut line).ok()? != 0 {
        visit(line.trim());
        line.clear();
    }
    Some(())
}

fn conntrack(input: impl BufRead) -> Option<(u64, u64)> {
    let (mut sw, mut hw) = (0, 0);
    scan(input, |line| {
        let mut software = false;
        for field in line.split_ascii_whitespace() {
            match field {
                "[HW_OFFLOAD]" => {
                    hw += 1;
                    return;
                }
                "[OFFLOAD]" => software = true,
                _ => (),
            }
        }
        if software {
            sw += 1;
        }
    })?;
    Some((sw, hw))
}

fn bindings(input: impl BufRead) -> Option<u64> {
    let mut count = 0;
    scan(input, |line| {
        if !line.is_empty() {
            count += 1;
        }
    })?;
    Some(count)
}

fn toggle(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "y" => Some(true),
        "0" | "false" | "no" | "off" | "n" => Some(false),
        _ => None,
    }
}

fn uci(key: &str) -> Option<bool> {
    let result = Command::new("/sbin/uci")
        .args(["-q", "get", key])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    toggle(std::str::from_utf8(&result.stdout).ok()?)
}

fn devices(raw: &str) -> Option<Vec<&str>> {
    let list = raw.trim().strip_prefix('{')?.strip_suffix('}')?;
    if list.trim().is_empty() {
        return Some(Vec::new());
    }
    list.split(',')
        .map(|part| {
            let name = part.trim().trim_matches('"');
            // Return interface names only, never raw nft output.
            (!name.is_empty()
                && name.len() <= 15
                && name.parse::<std::net::IpAddr>().is_err()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)))
            .then_some(name)
        })
        .collect()
}

// OpenWrt's nft may lack JSON support. Query just ft, not the firewall ruleset.
fn flowtable(raw: &str) -> Value {
    let Some((_, rest)) = raw.split_once("flowtable ft {") else {
        return Value::Null;
    };
    let Some((body, _)) = rest.rsplit_once('}') else {
        return Value::Null;
    };
    if !body.contains("hook ingress") {
        return Value::Null;
    }
    let mut offload = false;
    let mut interfaces = None;
    for statement in body.split([';', '\n']).map(str::trim) {
        if let Some(flags) = statement.strip_prefix("flags ") {
            offload = flags.split(',').any(|flag| flag.trim() == "offload");
        }
        if let Some(("devices", list)) = statement.split_once('=').map(|(k, v)| (k.trim(), v)) {
            interfaces = devices(list);
        }
    }
    json!({"present": true, "offload": offload, "devices": interfaces})
}

fn live_table() -> Value {
    let Ok(result) = Command::new("/usr/sbin/nft")
        .args(["list", "flowtable", "inet", "fw4", "ft"])
        .env("LC_ALL", "C")
        .output()
    else {
        return Value::Null;
    };
    if result.status.success() {
        flowtable(&String::from_utf8_lossy(&result.stdout))
    } else if String::from_utf8_lossy(&result.stderr).contains("No such file or directory") {
        json!({"present": false})
    } else {
        Value::Null
    }
}

fn reader(path: &str) -> Option<BufReader<File>> {
    File::open(path).ok().map(BufReader::new)
}

pub fn snapshot() -> Value {
    let flows = reader("/proc/net/nf_conntrack")
        .and_then(conntrack)
        .map(|(sw, hw)| json!({"sw": sw, "hw": hw}));
    let wed = fs::read_to_string("/sys/module/mt7915e/parameters/wed_enable")
        .ok()
        .and_then(|raw| toggle(&raw));
    json!({
        "uci": {
            "sw": uci("firewall.@defaults[0].flow_offloading"),
            "hw": uci("firewall.@defaults[0].flow_offloading_hw")
        },
        "flowtable": live_table(),
        "conntrack": flows,
        "ppe0": reader("/sys/kernel/debug/ppe0/bind").and_then(bindings),
        "ppe1": reader("/sys/kernel/debug/ppe1/bind").and_then(bindings),
        "wed": wed
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_exact_and_hardware_takes_precedence() {
        let rows = b"tcp [OFFLOAD]\nudp [HW_OFFLOAD]\ntcp [OFFLOAD] [HW_OFFLOAD]\ntcp [ASSURED] OFFLOAD [NOT_OFFLOAD]\n";
        assert_eq!(conntrack(&rows[..]), Some((1, 2)));
        assert_eq!(conntrack(&b""[..]), Some((0, 0)));
        assert_eq!(conntrack(&b"[OFFLOAD]\n\xff"[..]), None);
    }

    #[test]
    fn blanks_are_not_bindings_and_errors_are_not_zero() {
        assert_eq!(bindings(&b" \n"[..]), Some(0));
        assert_eq!(bindings(&b"a\n\t \nb"[..]), Some(2));
        assert_eq!(bindings(&b"a\n\xff"[..]), None);
        assert_eq!(toggle("Y\n"), Some(true));
        assert_eq!(toggle("N"), Some(false));
        assert_eq!(toggle("0"), Some(false));
        assert_eq!(toggle("1"), Some(true));
        assert_eq!(toggle(""), None);
        assert_eq!(toggle("2"), None);
    }

    #[test]
    fn only_scoped_flowtable_fields_are_returned() {
        let live = "table inet fw4 {\n flowtable ft {\n hook ingress priority filter;\n devices = { br-lan, \"eth0.2\", wan };\n flags offload;\n counter;\n }\n}";
        assert_eq!(
            flowtable(live),
            json!({
                "present": true, "offload": true, "devices": ["br-lan", "eth0.2", "wan"]
            })
        );
        let sw = live.replace("flags offload;", "").replace("wan", "offload");
        assert_eq!(flowtable(&sw)["offload"], false);
        assert!(flowtable(&live.replace("wan", "192.0.2.1"))["devices"].is_null());
        assert!(flowtable(&live.replace("flowtable ft", "flowtable other")).is_null());
        assert!(flowtable("").is_null());
    }
}
