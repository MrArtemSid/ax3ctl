use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

const PROBE: &str = include_str!("probe.sh");
const USAGE: &str = "ax3ctl check [--trace]   # --trace: HTTPS через оба WARP";

fn check(data: &str, trace: bool) -> (String, bool) {
    let has = |key: &str| data.lines().any(|s| s == key);
    let mut report = String::new();
    let mut ok = true;
    let mut test = |pass: bool, name: &str| {
        ok &= pass;
        let _ = writeln!(report, "{}  {name}", if pass { "OK  " } else { "FAIL" });
    };
    for (dev, via, country) in [("am", "6in4-henet", "NL"), ("am_v6", "wan", "RU")] {
        for (key, label) in [
            ("peer", "AWG = UCI"),
            ("route", via),
            ("guard", "nft guard"),
            ("oif", "IPv6 oif"),
        ] {
            test(has(&format!("{dev}.{key}")), &format!("{dev}: {label}"));
        }
        if trace {
            test(
                has(&format!("{dev}.trace={country}")),
                &format!("{dev}: warp=on, loc={country}"),
            );
        }
    }
    let ax3ctl = has("ax3ctl");
    if ax3ctl {
        for (key, label) in [
            ("enabled", "AX3CTL: ax3ctl.main.enabled=1"),
            ("core", "AX3CTL: procd sing-box /etc/ax3ctl/config.json"),
            ("momo_disabled", "momo.config.enabled=0"),
            ("momo_stopped", "Нет запущенных экземпляров procd momo"),
            ("no_momo_table", "Нет таблицы inet momo"),
            ("priority", "AX3CTL: prerouting priority -151"),
            ("tproxy", "AX3CTL: lan_tproxy → :12346"),
            ("rule4", "IPv4: 1025 fwmark 0x80/0xff lookup 1081"),
            ("rule6", "IPv6: 1025 fwmark 0x80/0xff lookup 1081"),
            ("local4", "IPv4: 1081 local 0.0.0.0/0 dev lo"),
            ("local6", "IPv6: 1081 local ::/0 dev lo"),
            ("controller", "Clash API: 127.0.0.1:19091 с секретом"),
        ] {
            test(has(key), label);
        }
    } else {
        test(has("profile"), "Momo: file:ax3-services.json");
        test(has("core"), "Momo включён, sing-box запущен");
        test(has("mark"), "UCI bypass_fwmark 0x10000/0x10000");
    }
    for (key, label) in [
        ("bypass", "nft return до lan_tproxy"),
        ("pilot", "fw4: ax3_bulk_pre → ax3_classify"),
        ("bulk4", "IPv4: ax3_bulk4 → mark"),
        ("bulk6", "IPv6: ax3_pd6 + ax3_bulk6 → mark"),
        ("pd", "ax3_pd6: есть /64"),
    ] {
        test(has(key), label);
    }
    let config_only = !ax3ctl && has("config_only");
    let mode = if config_only { "default" } else { "now" };
    for tag in [
        "svc-youtube",
        "svc-telegram",
        "svc-discord",
        "svc-github",
        "svc-github-api",
        "svc-ai",
    ] {
        let choice = ["block-check", "warp-v4", "direct-out"]
            .into_iter()
            .find(|c| has(&format!("{tag}={c}")));
        let allowed = match choice {
            Some("block-check") => true,
            Some("warp-v4") => tag != "svc-ai",
            Some("direct-out") => tag == "svc-github-api",
            _ => false,
        };
        let value = if has(tag) {
            choice.unwrap_or("выбор не подтверждён API")
        } else {
            "нет selector или правила"
        };
        test(has(tag) && allowed, &format!("{tag} {mode}: {value}"));
    }
    if config_only {
        report.push_str(
            "INFO  Clash API не настроен: фактический выбор не проверен, показан default.\n",
        );
    }
    let _ = writeln!(
        report,
        "INFO  HW offload в UCI: {}; для потока не доказан",
        if has("hw") {
            "включён"
        } else {
            "выключен или неизвестен"
        }
    );
    (report, ok)
}

fn snapshot(trace: bool) -> Option<String> {
    let mut child = Command::new("ssh")
        .args([
            "-T",
            "-oBatchMode=yes",
            "-oConnectTimeout=5",
            "-oStrictHostKeyChecking=yes",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=2",
            "root@192.168.1.1",
            if trace {
                "sh -s -- trace"
            } else {
                "sh -s -- check"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = child.stdin.take()?.write_all(PROBE.as_bytes());
    let output = child.wait_with_output().ok()?;
    sent.ok()?;
    let data = String::from_utf8(output.stdout).ok()?;
    (output.status.success() && data.ends_with("done\n")).then_some(data)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let trace = match args.as_slice() {
        [cmd] if cmd == "check" => false,
        [cmd, flag] if cmd == "check" && flag == "--trace" => true,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(data) = snapshot(trace) else {
        eprintln!("Ошибка SSH или неполный ответ роутера");
        return ExitCode::from(2);
    };
    let (report, ok) = check(&data, trace);
    print!("{report}");
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests;
