//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

/// SemVer precedence key: `major.minor.patch`, then a release outranks any prerelease of the
/// same core (`0.2.19-rc.1 < 0.2.19`). Build metadata (`+...`) is ignored.
fn parse(version: &str) -> (u64, u64, u64, bool) {
    let version = version.split_once('+').map_or(version, |(core, _)| core);
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(c, p)| (c, Some(p)));
    let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        pre.is_none(),
    )
}

/// The required floor: the 0.2.19 release.
const FLOOR: (u64, u64, u64, bool) = (0, 2, 19, true);

#[test]
fn the_comparator_honours_prerelease_precedence() {
    assert!(parse("0.2.19") >= FLOOR);
    assert!(parse("0.2.19+build.5") >= FLOOR);
    assert!(parse("0.2.20-rc.1") >= FLOOR);
    assert!(parse("0.3.0") >= FLOOR);
    assert!(parse("0.2.19-rc.1") < FLOOR);
    assert!(parse("0.2.19-alpha+build") < FLOOR);
    assert!(parse("0.2.18") < FLOOR);
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"pin-project-lite\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert!(
                parse(version) >= FLOOR,
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
