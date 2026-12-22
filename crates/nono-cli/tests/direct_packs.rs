use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    temp: tempfile::TempDir,
    source: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("temporary home");
        fs::create_dir(temp.path().join("config")).expect("config root");
        let source = temp.path().join("source");
        fs::create_dir(&source).expect("pack folder");
        fs::write(
            source.join("package.json"),
            r#"{"schema_version":1,"name":"demo","version":"0.1.0","artifacts":[
                {"type":"profile","path":"policy.json","install_as":"demo"}]}"#,
        )
        .expect("manifest");
        fs::write(
            source.join("policy.json"),
            r#"{"meta":{"name":"direct demo"},"filesystem":{"read":["$WORKDIR"]}}"#,
        )
        .expect("profile");
        Self { temp, source }
    }

    fn home(&self) -> &Path {
        self.temp.path()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nono"));
        command
            .args(args)
            .current_dir(&self.source)
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.home().join("config"))
            .env("XDG_STATE_HOME", self.home().join("state"))
            .env("NONO_NO_UPDATE_CHECK", "1");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run nono")
    }

    fn confirm(&self, args: &[&str]) {
        use std::io::Write;
        use std::process::Stdio;

        let pty = nix::pty::openpty(None, None).expect("confirmation terminal");
        let mut input = fs::File::from(pty.master);
        input
            .write_all(b"yes\n")
            .expect("answer host wiring prompt");
        let output = self
            .command(args)
            .stdin(Stdio::from(pty.slave))
            .output()
            .expect("run nono");
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("UTF-8 stdout")
    }

    fn fails(&self, args: &[&str], expected: &str) {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }

    fn key(&self, name: &str) -> (String, PathBuf) {
        let keyref = format!("file://{}", self.home().join(name).display());
        self.ok(&["trust", "keygen", "--keyref", &keyref]);
        let public = self.home().join(format!("{name}.pub.pem"));
        fs::write(
            &public,
            self.ok(&["trust", "export-key", "--pem", "--keyref", &keyref]),
        )
        .expect("export publisher key");
        (keyref, public)
    }
}

#[test]
fn direct_pull_rejects_registry_flags_but_allows_a_registry_environment_default() {
    let fixture = Fixture::new();
    fixture.fails(
        &[
            "pull",
            "--from",
            ".",
            "--registry",
            "https://example.invalid",
        ],
        "cannot be used with",
    );
    fixture.fails(
        &["pull", "--from", ".", "--fetch-only"],
        "cannot be used with",
    );
    let output = fixture
        .command(&["pull", "--from", ".", "--allow-unsigned"])
        .env("NONO_REGISTRY", "https://example.invalid")
        .output()
        .expect("run direct pull with a default registry");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn signed_pack_pull_inheritance_and_tamper_checks() {
    let fixture = Fixture::new();
    let (key, publisher) = fixture.key("publisher");
    let (_, other) = fixture.key("other");
    fixture.ok(&["pack", "sign", ".", "--keyref", &key]);
    let publisher = publisher.to_str().expect("publisher path");
    fixture.fails(
        &[
            "pull",
            "--from",
            ".",
            "--public-key",
            other.to_str().expect("other path"),
        ],
        "signature",
    );
    fixture.ok(&["pull", "--from", ".", "--public-key", publisher]);
    fixture.fails(
        &["pull", "--from", ".", "--allow-unsigned"],
        "publisher changed",
    );
    assert!(
        fixture
            .ok(&["pack", "verify", "@pack/demo"])
            .contains("sha256:")
    );
    fixture.ok(&["run", "--profile", "@pack/demo", "--", "/usr/bin/true"]);

    let profile_dir = fixture.home().join("config/nono/profiles");
    fs::create_dir_all(&profile_dir).expect("user profile dir");
    fs::write(
        profile_dir.join("demo.json"),
        r#"{"meta":{"name":"local demo"}}"#,
    )
    .expect("local profile");
    let registry = fixture.home().join("config/nono/packages/example/demo");
    fs::create_dir_all(registry.join("profiles")).expect("registry pack dir");
    fs::write(registry.join("package.json"), r#"{"schema_version":1,"name":"demo","artifacts":[{"type":"profile","path":"policy.json","install_as":"demo"}]}"#).expect("registry manifest");
    fs::write(
        registry.join("profiles/demo.json"),
        r#"{"meta":{"name":"registry demo"}}"#,
    )
    .expect("registry profile");

    for (selector, label) in [
        ("@pack/demo", "direct demo"),
        ("demo", "local demo"),
        ("example/demo", "registry demo"),
    ] {
        assert!(
            fixture
                .ok(&["profile", "show", selector, "--json"])
                .contains(label)
        );
    }
    fs::write(
        profile_dir.join("child.json"),
        r#"{"extends":"@pack/demo"}"#,
    )
    .expect("derived profile");
    assert!(
        fixture
            .ok(&["profile", "show", "child", "--json"])
            .contains("$WORKDIR")
    );

    fs::write(
        fixture.source.join("policy.json"),
        r#"{"meta":{"name":"changed demo"}}"#,
    )
    .expect("change published source");
    fixture.fails(
        &["pull", "--from", ".", "--public-key", publisher],
        "signed path and digest",
    );
    assert!(
        fixture
            .ok(&["profile", "show", "@pack/demo", "--json"])
            .contains("direct demo")
    );

    let root = fixture.home().join("state/nono/direct-packs/demo");
    let installed = fs::read_dir(root)
        .expect("pack state")
        .flatten()
        .map(|entry| entry.path().join("profiles/demo.json"))
        .find(|path| path.is_file())
        .expect("installed profile");
    let bundle = installed
        .parent()
        .expect("profiles")
        .parent()
        .expect("generation")
        .join(".nono-pack.bundle");
    let saved = fs::read(&bundle).expect("installed bundle");
    fs::remove_file(&bundle).expect("remove verification evidence");
    fixture.fails(
        &["pack", "verify", "@pack/demo"],
        "missing .nono-pack.bundle",
    );
    fs::write(&bundle, "{").expect("write incomplete bundle");
    fixture.fails(
        &["run", "--profile", "child", "--", "/usr/bin/true"],
        "bundle",
    );
    fs::write(bundle, saved).expect("restore bundle");
    fs::write(installed, "{}").expect("change installed bytes");
    fixture.fails(
        &["pack", "verify", "@pack/demo"],
        "installed pack files changed",
    );
    fixture.fails(
        &["profile", "show", "child"],
        "installed pack files changed",
    );
    fixture.fails(
        &[
            "run",
            "--trust-override",
            "--profile",
            "child",
            "--",
            "/usr/bin/true",
        ],
        "installed pack files changed",
    );
}

#[test]
fn malformed_pack_paths_and_profile_references_fail_validation() {
    let fixture = Fixture::new();
    let manifest = fixture.source.join("package.json");
    fs::write(
        &manifest,
        r#"{"schema_version":1,"name":"demo","artifacts":[
        {"type":"profile","path":"policy.json","install_as":"demo"},
        {"type":"plugin","path":"Policy.json"}]}"#,
    )
    .expect("manifest with colliding paths");
    fixture.fails(&["pack", "sign", "."], "duplicate pack path");

    fs::write(
        &manifest,
        r#"{"schema_version":1,"name":"demo","artifacts":[
        {"type":"profile","path":"missing.json","install_as":"demo"}]}"#,
    )
    .expect("manifest with missing artifact");
    fixture.fails(&["pack", "sign", "."], "missing pack artifact");

    fs::write(
        &manifest,
        r#"{"schema_version":1,"name":"demo","artifacts":[
        {"type":"profile","path":"policy.json","install_as":"demo"},
        {"type":"plugin","path":"patch.json"}],
        "wiring":[{"type":"json_merge","file":"$HOME/settings.json","patch":"patch.json"}]}"#,
    )
    .expect("manifest with JSON wiring");
    fs::write(fixture.source.join("patch.json"), "[]").expect("write non-object patch");
    fixture.fails(&["pack", "sign", "."], "must be a JSON object");

    fs::write(
        fixture.source.join("local.json"),
        r#"{"packs":["@pack/demo/internal"]}"#,
    )
    .expect("invalid pack reference");
    fixture.fails(
        &["profile", "show", "./local.json", "--json"],
        "invalid direct pack name",
    );
}

#[test]
fn unsigned_local_dev_requires_opt_in_and_profile_subset() {
    let fixture = Fixture::new();
    fixture.fails(&["pull", "--from", "."], "missing pack signature");
    fixture.ok(&["pull", "--from", ".", "--allow-unsigned"]);
    assert!(
        fixture
            .ok(&["pack", "verify", "@pack/demo"])
            .contains("unsigned")
    );
    fixture.fails(
        &["pack", "activate", "@pack/demo", "--wiring"],
        "requires a signed pack",
    );
    fixture.ok(&["pin", "@pack/demo"]);
    fs::write(
        fixture.source.join("policy.json"),
        r#"{"meta":{"name":"second revision"}}"#,
    )
    .expect("update source");
    fixture.fails(
        &["pull", "--from", ".", "--allow-unsigned"],
        "pack is pinned",
    );
    fixture.ok(&["unpin", "@pack/demo"]);
    fixture.ok(&["pull", "--from", ".", "--allow-unsigned"]);

    fs::write(
        fixture.source.join("policy.json"),
        r#"{"session_hooks":{"before":{"script":"$PACK_DIR/bin/setup.sh"}}}"#,
    )
    .expect("declare a host hook");
    fixture.fails(
        &["pull", "--from", ".", "--allow-unsigned"],
        "only meta and filesystem",
    );
    fixture.ok(&["remove", "@pack/demo"]);
    fixture.fails(&["pack", "verify", "@pack/demo"], "is not installed");
}

#[test]
fn signed_pack_host_actions_require_explicit_approval() {
    let fixture = Fixture::new();
    let (key, publisher) = fixture.key("publisher");
    fs::create_dir(fixture.source.join("scripts")).expect("script directory");
    fs::write(
        fixture.source.join("scripts/setup"),
        "#!/bin/sh\n: > builtin-hook-ran\n",
    )
    .expect("hook script");
    fs::write(fixture.source.join("notice.txt"), "example instructions").expect("instructions");
    fs::write(
        fixture.source.join("package.json"),
        r#"{"schema_version":1,"name":"demo","artifacts":[
            {"type":"profile","path":"policy.json","install_as":"demo"},
            {"type":"plugin","path":"scripts/setup"},
            {"type":"instruction","path":"notice.txt","placement":"project"}
        ],"wiring":[
            {"type":"symlink","link":"$HOME/installed-hook","target":"$PACK_DIR/scripts/setup"}
        ]}"#,
    )
    .expect("manifest");
    fs::write(
        fixture.source.join("policy.json"),
        r#"{"session_hooks":{"before":{"script":"$PACK_DIR/scripts/setup"}}}"#,
    )
    .expect("profile hook");
    fixture.ok(&["pack", "sign", ".", "--keyref", &key]);
    let publisher = publisher.to_str().expect("publisher path");
    fixture.ok(&["pull", "--from", ".", "--public-key", publisher]);
    assert!(!fixture.home().join("installed-hook").exists());
    fixture.ok(&["profile", "validate", "@pack/demo"]);
    fixture.fails(
        &["run", "--profile", "@pack/demo", "--", "/usr/bin/true"],
        "separate approval",
    );
    assert!(!fixture.source.join("builtin-hook-ran").exists());

    fixture.ok(&[
        "pull",
        "--from",
        ".",
        "--public-key",
        publisher,
        "--allow-hooks",
    ]);
    fixture.confirm(&["pack", "activate", "@pack/demo", "--wiring"]);
    assert!(fixture.home().join("installed-hook").is_symlink());
    fixture.ok(&["run", "--profile", "@pack/demo", "--", "/usr/bin/true"]);
    assert!(fixture.source.join("builtin-hook-ran").is_file());
    fixture.ok(&["pack", "deactivate", "@pack/demo"]);
    assert!(!fixture.home().join("installed-hook").is_symlink());
    fixture.ok(&["run", "--profile", "@pack/demo", "--", "/usr/bin/true"]);
    fixture.ok(&["remove", "@pack/demo"]);
}
