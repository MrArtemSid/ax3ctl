use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

const PROBE: &str = include_str!("probe.sh");
const DEFAULT_HOST: &str = "root@192.168.1.1";
const USAGE: &str = "ax3ctl check [--host USER@HOST|ALIAS] [--pilot] [--trace]
  Без флагов: AX3CTL на br-lan, IPv4/IPv6, DNS, TPROXY и выбор шести сервисов по API.
  --host   Адрес SSH или псевдоним из ~/.ssh/config (по умолчанию root@192.168.1.1).
  --pilot  Дополнительно: AX3000T, AWG, HE, WARP и правила fw4 ax3_bulk.
  --trace  Включает --pilot и проверяет HTTPS Cloudflare через am (NL) и am_v6 (RU).
Коды: 0 — норма, 1 — расхождение, 2 — неверная команда, ошибка SSH или неполный ответ.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Check,
    Pilot,
    Trace,
}

impl Mode {
    fn command(self) -> &'static str {
        match self {
            Self::Check => "sh -s -- check",
            Self::Pilot => "sh -s -- pilot",
            Self::Trace => "sh -s -- trace",
        }
    }
}

fn options(args: &[std::ffi::OsString]) -> Option<(&str, Mode)> {
    let mut args = args.iter();
    if args.next()? != "check" {
        return None;
    }
    let mut host = None;
    let mut pilot = false;
    let mut trace = false;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--pilot" if !pilot => pilot = true,
            "--trace" if !trace => trace = true,
            "--host" if host.is_none() => {
                let target = args.next()?.to_str()?;
                let valid = |part: &str| {
                    !part.is_empty()
                        && !part.starts_with('-')
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                };
                let (user, name) = target.split_once('@').unzip();
                if user.is_some_and(|s| !valid(s)) || !valid(name.unwrap_or(target)) {
                    return None;
                }
                host = Some(target);
            }
            _ => return None,
        }
    }
    let mode = if trace {
        Mode::Trace
    } else if pilot {
        Mode::Pilot
    } else {
        Mode::Check
    };
    Some((host.unwrap_or(DEFAULT_HOST), mode))
}

fn check(data: &str, mode: Mode) -> (String, bool) {
    let has = |key: &str| data.lines().any(|s| s == key);
    let mut report = String::new();
    let mut ok = true;
    let mut test = |pass: bool, name: &str| {
        ok &= pass;
        let _ = writeln!(report, "{}  {name}", if pass { "OK  " } else { "FAIL" });
    };
    for (key, label) in [
        ("enabled", "AX3CTL: ax3ctl.main.enabled=1"),
        ("core", "AX3CTL: procd sing-box /etc/ax3ctl/config.json"),
        ("priority", "AX3CTL: prerouting priority -151"),
        ("lan", "AX3CTL: br-lan → lan_tproxy"),
        ("tproxy", "AX3CTL: lan_tproxy → :12346, mark и drop"),
        ("transparent", "AX3CTL: TCP/UDP :::12346"),
        ("dns", "AX3CTL: TCP/UDP :::5354"),
        ("answer", "DNS: ответ A через 127.0.0.1:5354"),
        ("rule4", "IPv4: 1025 fwmark 0x80/0xff lookup 1081"),
        ("rule6", "IPv6: 1025 fwmark 0x80/0xff lookup 1081"),
        ("local4", "IPv4: 1081 local 0.0.0.0/0 dev lo"),
        ("local6", "IPv6: 1081 local ::/0 dev lo"),
        ("controller", "Clash API: 127.0.0.1:19091 с секретом"),
    ] {
        test(has(key), label);
    }
    if mode != Mode::Check {
        for (dev, via, country) in [("am", "6in4-henet", "NL"), ("am_v6", "wan", "RU")] {
            for (key, label) in [
                ("peer", "AWG = UCI"),
                ("route", via),
                ("guard", "nft guard"),
                ("oif", "IPv6 oif"),
            ] {
                test(has(&format!("{dev}.{key}")), &format!("{dev}: {label}"));
            }
            if mode == Mode::Trace {
                test(
                    has(&format!("{dev}.trace={country}")),
                    &format!("{dev}: warp=on, loc={country}"),
                );
            }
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
    }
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
        let policy = has(&format!("{tag}.policy"));
        let reason = if has(tag) && !policy {
            " (неверный список выходов)"
        } else {
            ""
        };
        test(
            has(tag) && policy && allowed,
            &format!("{tag} now: {value}{reason}"),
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

fn snapshot(host: &str, mode: Mode) -> Option<String> {
    let mut child = Command::new("ssh")
        .args([
            "-T",
            "-oBatchMode=yes",
            "-oConnectTimeout=5",
            "-oStrictHostKeyChecking=yes",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=2",
            "--",
            host,
            mode.command(),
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
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some((host, mode)) = options(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let Some(data) = snapshot(host, mode) else {
        eprintln!("Ошибка SSH или неполный ответ роутера");
        return ExitCode::from(2);
    };
    let (report, ok) = check(&data, mode);
    print!("{report}");
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests;
