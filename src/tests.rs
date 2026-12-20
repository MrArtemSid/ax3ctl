use super::*;
use std::process::Command;

fn fixture(fault: &str, trace: bool) -> (String, bool) {
    let script = format!("{}\n{}", include_str!("fixture.sh"), PROBE);
    let out = Command::new("/bin/sh")
        .args(["-c", &script, "sh", if trace { "trace" } else { "check" }])
        .env("fault", fault)
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let data = String::from_utf8(out.stdout).unwrap();
    assert!(data.ends_with("done\n"));
    assert!(!data.contains("2001:db8") && !data.contains("SECRET"));
    check(&data, trace)
}
#[test]
fn baseline() {
    let (report, ok) = fixture("", false);
    assert!(ok, "{report}");
    assert!(report.contains("svc-github-api") && report.contains("direct-out"));
    assert!(report.contains("не доказан"));
}
#[test]
fn ax3ctl_uses_live_choices() {
    for fault in ["ax-ok", "ax-named"] {
        let (report, ok) = fixture(fault, false);
        assert!(ok && report.contains("AX3CTL"), "{report}");
        assert!(report.contains("svc-youtube now: warp-v4"), "{report}");
        assert!(!report.contains("default") && !report.contains("file:ax3-services"));
    }
}
#[test]
fn failures() {
    for (fault, expected) in [
        ("route", "am: 6in4-henet"),
        ("guard", "am_v6: nft guard"),
        ("mark", "nft return"),
        ("oif", "am: IPv6 oif"),
        ("selector", "svc-ai"),
        ("pd", "ax3_pd6: есть"),
        ("api", "не подтверждён API"),
        ("ax-dead", "AX3CTL: procd"),
        ("ax-disabled", "ax3ctl.main.enabled"),
        ("ax-command", "AX3CTL: procd"),
        ("ax-exe", "AX3CTL: procd"),
        ("ax-config", "AX3CTL: procd"),
        ("ax-both", "momo.config.enabled"),
        ("ax-momo-live", "procd momo"),
        ("ax-momo-table", "inet momo"),
        ("ax-no-table", "lan_tproxy"),
        ("ax-mark", "nft return"),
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
        let (report, ok) = fixture(fault, false);
        assert!(
            !ok && report
                .lines()
                .any(|l| l.starts_with("FAIL") && l.contains(expected)),
            "{fault}: {report}"
        );
    }
}
#[test]
fn no_api_is_configuration_only() {
    let (report, ok) = fixture("offline", false);
    assert!(
        ok && report.contains("default") && report.contains("не проверен"),
        "{report}"
    );
}
#[test]
fn trace_only_when_requested() {
    assert!(fixture("", true).1);
    assert!(!fixture("country", true).1);
    assert!(fixture("country", false).1);
}
#[test]
fn unknown_input_not_echoed() {
    let (report, ok) = check("svc-ai\nsvc-ai=SECRET\nhw\ndone\n", false);
    assert!(!ok && !report.contains("SECRET"));
}
