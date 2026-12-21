use super::*;
use std::process::Command;

fn fixture(fault: &str, mode: Mode) -> (String, bool) {
    let script = format!("{}\n{}", include_str!("fixture.sh"), PROBE);
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            &script,
            "sh",
            mode.command().strip_prefix("sh -s -- ").unwrap(),
        ])
        .env("fault", fault)
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let data = String::from_utf8(out.stdout).unwrap();
    assert!(data.ends_with("done\n"));
    assert!(!data.contains("2001:db8") && !data.contains("SECRET"));
    assert!(!data.contains(&format!("{:064}", 1)));
    check(&data, mode)
}
#[test]
fn standard_openwrt_needs_no_pilot() {
    let (report, ok) = fixture("ax-basic", Mode::Check);
    assert!(
        ok && !report.contains("ax3_bulk") && !report.contains("6in4-henet"),
        "{report}"
    );
    assert!(report.contains("svc-github-api now: direct-out"));
    assert!(report.contains("svc-youtube now: block-check"));
    assert!(report.contains("не доказан"));
    assert!(!fixture("ax-basic", Mode::Pilot).1);
}
#[test]
fn ax3ctl_uses_live_choices() {
    for fault in ["ax-ok", "ax-named", "ax-normalized"] {
        let (report, ok) = fixture(fault, Mode::Check);
        assert!(ok && report.contains("AX3CTL"), "{report}");
        assert!(report.contains("svc-youtube now: warp-v4"), "{report}");
        assert!(!report.contains("default"));
    }
}
fn fails(fault: &str, mode: Mode, expected: &str) {
    let (report, ok) = fixture(fault, mode);
    assert!(
        !ok && report
            .lines()
            .any(|l| l.starts_with("FAIL") && l.contains(expected)),
        "{fault}: {report}"
    );
}
#[test]
fn pilot_checks_are_opt_in() {
    assert!(fixture("", Mode::Pilot).1);
    for (fault, expected) in [
        ("route", "am: 6in4-henet"),
        ("guard", "am_v6: nft guard"),
        ("mark", "nft return"),
        ("ax-mark", "nft return"),
        ("oif", "am: IPv6 oif"),
        ("pd", "ax3_pd6: есть"),
        ("bulk", "ax3_bulk4"),
    ] {
        assert!(fixture(fault, Mode::Check).1, "{fault}");
        fails(fault, Mode::Pilot, expected);
    }
}
#[test]
fn failures() {
    for (fault, expected) in [
        ("unsafe-list", "svc-ai"),
        ("ax-second", "AX3CTL: procd"),
        ("selector", "svc-ai"),
        ("missing-tag", "svc-ai"),
        ("missing-rule", "svc-ai"),
        ("not-configured", "svc-youtube"),
        ("direct", "svc-github now: direct-out"),
        ("unknown", "svc-ai"),
        ("ax-extra", "AX3CTL: procd"),
        ("ax-stopped", "AX3CTL: procd"),
        ("foreign-api", "127.0.0.1:19091"),
        ("public-api", "127.0.0.1:19091"),
        ("sockets-error", "TCP/UDP :::5354"),
        ("no-tcp-5354", "TCP/UDP :::5354"),
        ("no-udp-5354", "TCP/UDP :::5354"),
        ("no-tcp-12346", "TCP/UDP :::12346"),
        ("no-udp-12346", "TCP/UDP :::12346"),
        ("dns-empty", "DNS: ответ"),
        ("dns-error", "DNS: ответ"),
        ("fail-open", "mark и drop"),
        ("ax-toggle", "mark и drop"),
        ("no-lan", "br-lan"),
        ("no-jump", "br-lan"),
        ("api", "не подтверждён API"),
        ("ax-dead", "AX3CTL: procd"),
        ("ax-disabled", "ax3ctl.main.enabled"),
        ("ax-command", "AX3CTL: procd"),
        ("ax-exe", "AX3CTL: procd"),
        ("ax-config", "AX3CTL: procd"),
        ("ax-no-table", "lan_tproxy"),
        ("ax-priority", "-151"),
        ("ax-port", ":12346"),
        ("ax-rule4", "IPv4: 1025"),
        ("ax-rule6", "IPv6: 1025"),
        ("ax-old-table", "1081"),
        ("ax-conflict", "IPv4: 1025"),
        ("ax-route4", "IPv4: 1081"),
        ("ax-route6", "IPv6: 1081"),
        ("ax-offline", "svc-youtube now: выбор не подтверждён API"),
        ("ax-public", "127.0.0.1:19091"),
        ("ax-wrong-port", "127.0.0.1:19091"),
        ("ax-no-secret", "127.0.0.1:19091"),
        ("ax-bad-secret", "127.0.0.1:19091"),
        ("ax-api-error", "не подтверждён API"),
        ("ax-selector", "svc-ai now: direct-out"),
    ] {
        fails(fault, Mode::Check, expected);
    }
}
#[test]
fn trace_only_when_requested() {
    assert!(fixture("", Mode::Trace).1);
    fails("country", Mode::Trace, "warp=on, loc=NL");
    fails("pd", Mode::Trace, "ax3_pd6: есть");
    assert!(fixture("country", Mode::Pilot).1);
}
#[test]
fn options_and_host_safety() {
    let parse = |args: &[&str]| {
        let args: Vec<_> = args.iter().map(std::ffi::OsString::from).collect();
        options(&args).map(|(h, m)| (h.to_owned(), m))
    };
    assert_eq!(
        parse(&["check"]),
        Some(("root@192.168.1.1".into(), Mode::Check))
    );
    assert_eq!(
        parse(&["check", "--host", "router-lan", "--pilot"]),
        Some(("router-lan".into(), Mode::Pilot))
    );
    assert_eq!(
        parse(&["check", "--trace", "--host", "user@router.lan"]),
        Some(("user@router.lan".into(), Mode::Trace))
    );
    assert_eq!(
        parse(&["check", "--trace", "--pilot"]),
        Some((DEFAULT_HOST.into(), Mode::Trace))
    );
    for bad in [
        "",
        "-V",
        "-oProxyCommand=x",
        "user@-host",
        "--pilot",
        "user@",
        "@host",
        "x@y@z",
        "host cmd",
        "x;id",
        "x\n",
    ] {
        assert_eq!(parse(&["check", "--host", bad]), None);
    }
    assert_eq!(parse(&["check", "--host"]), None);
    assert_eq!(parse(&["check", "--host", "x", "--host", "y"]), None);
    assert_eq!(parse(&["check", "--unknown"]), None);
}
#[test]
fn unknown_input_not_echoed() {
    let (report, ok) = check("svc-ai\nsvc-ai=SECRET\nhw\ndone\n", Mode::Check);
    assert!(!ok && !report.contains("SECRET"));
}
