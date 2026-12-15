//! Tests of installing packs, with local Git repositories.

use std::path::{Path, PathBuf};
use std::process::Command;

use capibara_rules::{Policy, SignatureStatus, Store, load_pack};

/// A temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("capibara-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(directory: &Path, arguments: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git {arguments:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

/// Writes a version of a pack and tags it.
fn release(repository: &Path, manifest: &str, rule: &str, tag: &str) {
    std::fs::create_dir_all(repository.join("rules")).unwrap();
    std::fs::write(repository.join("pack.toml"), manifest).unwrap();
    std::fs::write(repository.join("rules/main.rule"), rule).unwrap();
    git(repository, &["add", "-A"]);
    git(repository, &["commit", "-q", "-m", tag]);
    git(repository, &["tag", tag]);
}

const RULE: &str =
    "rule one { meta { name = \"one\" scope = function } match(F) :- function(F). }\n";

#[test]
fn installs_updates_and_resolves_packs() {
    let scratch = Scratch::new("store");
    let core = scratch.0.join("core");
    std::fs::create_dir_all(&core).unwrap();
    git(&core, &["init", "-q"]);
    release(
        &core,
        "[pack]\nname = \"core\"\nversion = \"1.0.0\"\nschema = \"^0.2\"\n",
        RULE,
        "v1.0.0",
    );
    release(
        &core,
        "[pack]\nname = \"core\"\nversion = \"1.1.0\"\nschema = \"^0.2\"\n",
        RULE,
        "v1.1.0",
    );

    let net = scratch.0.join("net");
    std::fs::create_dir_all(&net).unwrap();
    git(&net, &["init", "-q"]);
    // A literal string, so that the backslashes of Windows paths aren't escapes.
    let manifest = format!(
        "[pack]\nname = \"net\"\nversion = \"0.1.0\"\nschema = \"^0.2\"\n\n[dependencies]\ncore = {{ git = '{}', version = \"^1.0\" }}\n",
        core.display()
    );
    let net_rule = "rule two { meta { name = \"two\" scope = function } match(F) :- capability(core.one, F). }\n";
    release(&net, &manifest, net_rule, "0.1.0");

    let store = Store::open(scratch.0.join("home"));
    // An exact version.
    let added = store
        .add(&format!("{}@1.0.0", core.display()), Policy::default())
        .unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].entry.version, "1.0.0");
    assert!(
        added[0]
            .entry
            .commit
            .as_ref()
            .is_some_and(|commit| commit.len() == 40)
    );

    // The dependency is already met, so only net installs. A file URL
    // names a Git repository, where a plain path would name a directory.
    let added = store
        .add(&format!("file://{}", net.display()), Policy::default())
        .unwrap();
    assert_eq!(
        added
            .iter()
            .map(|installed| installed.entry.name.as_str())
            .collect::<Vec<_>>(),
        ["net"]
    );
    let lock = store.lock().unwrap();
    assert_eq!(lock["core"].version, "1.0.0");
    assert!(lock["net"].git);

    // An exact version stays where it is.
    assert!(store.update(Policy::default()).unwrap().is_empty());
    // A requirement moves to the newest matching version.
    store
        .add(&format!("{}@^1.0", core.display()), Policy::default())
        .unwrap();
    assert_eq!(store.lock().unwrap()["core"].version, "1.1.0");

    // Installed packs and their dependencies.
    let installed = store.installed().unwrap();
    assert_eq!(installed.len(), 2);
    let net_pack = installed
        .iter()
        .find(|pack| pack.manifest.name == "net")
        .unwrap();
    let dependencies = store.dependencies(net_pack).unwrap();
    assert_eq!(dependencies.len(), 1);
    assert_eq!(dependencies[0].manifest.name, "core");
    // The installed copy has no Git directory.
    assert!(!store.root().join("packs/core/.git").exists());

    // A version that doesn't exist.
    let error = store
        .add(&format!("{}@^2.0", core.display()), Policy::default())
        .unwrap_err();
    assert!(error.to_string().contains("no version tag"), "{error}");
}

#[test]
fn installs_packs_from_directories() {
    let scratch = Scratch::new("store-local");
    let source = scratch.0.join("local");
    std::fs::create_dir_all(source.join("rules/nested")).unwrap();
    std::fs::write(
        source.join("pack.toml"),
        "[pack]\nname = \"local\"\nversion = \"0.2.0\"\nschema = \"^0.2\"\n",
    )
    .unwrap();
    std::fs::write(source.join("rules/nested/a.rule"), RULE).unwrap();
    std::fs::write(source.join("rules/readme.txt"), "not a rule").unwrap();
    let store = Store::open(scratch.0.join("home"));
    let added = store
        .add(&source.display().to_string(), Policy::default())
        .unwrap();
    assert_eq!(added[0].entry.name, "local");
    assert!(!added[0].entry.git);
    let pack = load_pack(&store.root().join("packs/local")).unwrap();
    assert_eq!(pack.files.len(), 1);
    assert_eq!(pack.files[0].0, "rules/nested/a.rule");
    assert!(pack.supports_schema("0.2.0"));
    assert!(!pack.supports_schema("0.1.0"));
    assert!(!pack.supports_schema("0.3.0"));
}

/// Makes an Ed25519 key pair without a passphrase, or returns None if
/// ssh-keygen isn't installed. Returns the private key's path and the
/// public key's text.
fn key(directory: &Path, name: &str) -> Option<(PathBuf, String)> {
    let path = directory.join(name);
    let output = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&path)
        .output()
        .ok()?;
    assert!(output.status.success(), "{output:?}");
    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    Some((path, public))
}

/// Writes a version of a pack, signs it with a key if one is given, and
/// tags it.
fn signed_release(repository: &Path, name: &str, version: &str, signer: Option<&Path>) {
    std::fs::create_dir_all(repository.join("rules")).unwrap();
    std::fs::write(
        repository.join("pack.toml"),
        format!("[pack]\nname = \"{name}\"\nversion = \"{version}\"\nschema = \"^1.0\"\n"),
    )
    .unwrap();
    std::fs::write(repository.join("rules/main.rule"), RULE).unwrap();
    let _ = std::fs::remove_file(repository.join("pack.sig"));
    if let Some(key) = signer {
        capibara_rules::sign(repository, key).unwrap();
    }
    git(repository, &["add", "-A"]);
    git(repository, &["commit", "-q", "-m", version]);
    git(repository, &["tag", version]);
}

#[test]
fn checks_signatures_of_packs() {
    let scratch = Scratch::new("store-signed");
    let Some((alice, alice_public)) = key(&scratch.0, "alice") else {
        eprintln!("ssh-keygen isn't installed; skipping");
        return;
    };
    let (mallory, _) = key(&scratch.0, "mallory").unwrap();
    let repository = scratch.0.join("net");
    std::fs::create_dir_all(&repository).unwrap();
    git(&repository, &["init", "-q"]);
    signed_release(&repository, "net", "1.0.0", Some(&alice));
    let url = format!("file://{}", repository.display());
    let store = Store::open(scratch.0.join("home"));
    let required = Policy {
        require_signature: true,
    };

    // A key that nobody trusts isn't enough when signatures are required.
    let error = store.add(&url, required).unwrap_err().to_string();
    assert!(error.contains("which you don't trust"), "{error}");
    let mut trusted = store.trusted_keys().unwrap();
    trusted.add(
        "net",
        capibara_rules::parse_public_key(&alice_public).unwrap(),
    );
    trusted.save(&store.trusted_keys_path()).unwrap();
    let added = store.add(&url, required).unwrap();
    assert!(
        matches!(&added[0].signature, SignatureStatus::Trusted(fingerprint) if fingerprint.starts_with("SHA256:"))
    );
    let lock = store.lock().unwrap();
    assert!(
        lock["net"]
            .signer
            .as_ref()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );
    assert!(lock["net"].digest.as_ref().unwrap().starts_with("sha256:"));

    // Another key, or no signature, can't replace the installed version,
    // even when signatures aren't required.
    signed_release(&repository, "net", "1.1.0", Some(&mallory));
    let error = store
        .add(&format!("{url}@1.1.0"), Policy::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("but the installed version was signed by SHA256:"),
        "{error}"
    );
    signed_release(&repository, "net", "1.2.0", None);
    let error = store
        .add(&format!("{url}@1.2.0"), Policy::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("isn't signed, but the installed version"),
        "{error}"
    );

    // A signature of other files is invalid.
    signed_release(&repository, "net", "1.3.0", Some(&alice));
    std::fs::write(repository.join("rules/extra.rule"), RULE).unwrap();
    git(&repository, &["add", "-A"]);
    git(&repository, &["commit", "-q", "-m", "1.3.1"]);
    std::fs::write(
        repository.join("pack.toml"),
        "[pack]\nname = \"net\"\nversion = \"1.3.1\"\nschema = \"^1.0\"\n",
    )
    .unwrap();
    git(&repository, &["commit", "-q", "-a", "-m", "1.3.1"]);
    git(&repository, &["tag", "1.3.1"]);
    let error = store
        .add(&format!("{url}@1.3.1"), Policy::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("doesn't match the files of the pack"),
        "{error}"
    );
    // The signer's own key moves on.
    store.add(&format!("{url}@1.3.0"), required).unwrap();

    // Installed files that change are noticed.
    let verified = store.verify_installed().unwrap();
    assert!(matches!(
        verified[0].result,
        Ok(SignatureStatus::Trusted(_))
    ));
    std::fs::write(store.root().join("packs/net/rules/main.rule"), "# gone\n").unwrap();
    let verified = store.verify_installed().unwrap();
    assert_eq!(
        verified[0].result,
        Err("its files changed after it was installed".to_string())
    );
}

#[test]
fn installs_packs_from_the_index() {
    let scratch = Scratch::new("store-index");
    let Some((alice, alice_public)) = key(&scratch.0, "alice") else {
        eprintln!("ssh-keygen isn't installed; skipping");
        return;
    };
    let net = scratch.0.join("net");
    std::fs::create_dir_all(&net).unwrap();
    git(&net, &["init", "-q"]);
    signed_release(&net, "net", "0.1.0", Some(&alice));
    signed_release(&net, "net", "0.2.0", Some(&alice));

    // An index with the pack, its key, and an entry that is wrong.
    let index = scratch.0.join("index");
    std::fs::create_dir_all(index.join("packs")).unwrap();
    git(&index, &["init", "-q"]);
    std::fs::write(index.join("index.toml"), "[index]\nformat = 1\n").unwrap();
    std::fs::write(
        index.join("packs/net.toml"),
        format!(
            "name = \"net\"\ndescription = \"Network capabilities.\"\ngit = 'file://{}'\ntags = [\"network\"]\nkeys = [\"{}\"]\n",
            net.display(),
            alice_public.trim()
        ),
    )
    .unwrap();
    std::fs::write(
        index.join("packs/broken.toml"),
        "name = \"other\"\ndescription = \"x\"\ngit = \"https://example.com/x.git\"\n",
    )
    .unwrap();
    git(&index, &["add", "-A"]);
    git(&index, &["commit", "-q", "-m", "index"]);

    let store = Store::open(scratch.0.join("home"));
    std::fs::create_dir_all(store.root()).unwrap();
    std::fs::write(
        store.root().join("config.toml"),
        format!(
            "index = 'file://{}'\nrequire_signatures = true\n",
            index.display()
        ),
    )
    .unwrap();
    let error = store.add("net", Policy::default()).unwrap_err().to_string();
    assert!(error.contains("capibara index update"), "{error}");
    let (loaded, problems) = store.update_index().unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("must be other.toml"), "{problems:?}");
    assert_eq!(loaded.search(&["NETWORK".into()]).len(), 1);

    // The index's key is trusted for the pack, so the configuration's
    // requirement of signatures is met.
    let added = store.add("net@^0.1", Policy::default()).unwrap();
    assert_eq!(added[0].entry.version, "0.1.0");
    assert!(matches!(added[0].signature, SignatureStatus::Trusted(_)));

    // A pack that depends on net by name finds it in the index.
    let app = scratch.0.join("app");
    std::fs::create_dir_all(app.join("rules")).unwrap();
    std::fs::write(
        app.join("pack.toml"),
        "[pack]\nname = \"app\"\nversion = \"1.0.0\"\nschema = \"^1.0\"\n\n[dependencies]\nnet = { version = \"^0.2\" }\n",
    )
    .unwrap();
    let error = store
        .add(&app.display().to_string(), Policy::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("app 1.0.0 isn't signed"), "{error}");
    std::fs::write(
        store.root().join("config.toml"),
        format!("index = 'file://{}'\n", index.display()),
    )
    .unwrap();
    let added = store
        .add(&app.display().to_string(), Policy::default())
        .unwrap();
    let names: Vec<(&str, &str)> = added
        .iter()
        .map(|installed| {
            (
                installed.entry.name.as_str(),
                installed.entry.version.as_str(),
            )
        })
        .collect();
    assert_eq!(names, [("app", "1.0.0"), ("net", "0.2.0")]);
}

#[test]
fn refuses_hostile_packs() {
    let scratch = Scratch::new("store-hostile");
    let store = Store::open(scratch.0.join("home"));

    // A symbolic link in a repository is refused before anything is read
    // through it. Making one on Windows needs a privilege, so only Unix
    // tests this.
    #[cfg(unix)]
    {
        let linked = scratch.0.join("linked");
        std::fs::create_dir_all(linked.join("rules")).unwrap();
        git(&linked, &["init", "-q"]);
        std::fs::write(
            linked.join("pack.toml"),
            "[pack]\nname = \"linked\"\nversion = \"1.0.0\"\nschema = \"^1.0\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/", linked.join("rules/everything")).unwrap();
        git(&linked, &["add", "-A"]);
        git(&linked, &["commit", "-q", "-m", "1.0.0"]);
        git(&linked, &["tag", "1.0.0"]);
        let error = store
            .add(&format!("file://{}", linked.display()), Policy::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("symbolic links"), "{error}");
        assert!(!store.root().join("packs/linked").exists());
    }

    // A URL that git would read as an option.
    let error = store
        .add("--upload-pack=touch /tmp/x@1.0.0", Policy::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("isn't a URL of a Git repository"), "{error}");
    let manifest = "[pack]\nname = \"a\"\nversion = \"1.0.0\"\nschema = \"^1.0\"\n[dependencies]\nb = { git = \"--upload-pack=touch /tmp/x\" }\n";
    let error = capibara_rules::parse_manifest(manifest, Path::new("pack.toml"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("bad git URL"), "{error}");
}

#[test]
fn the_index_cannot_change_a_packs_key() {
    let scratch = Scratch::new("store-index-key");
    let Some((alice, alice_public)) = key(&scratch.0, "alice") else {
        eprintln!("ssh-keygen isn't installed; skipping");
        return;
    };
    let (mallory, mallory_public) = key(&scratch.0, "mallory").unwrap();
    // The real pack, signed by alice, and a copy signed by mallory.
    let real = scratch.0.join("real");
    std::fs::create_dir_all(&real).unwrap();
    git(&real, &["init", "-q"]);
    signed_release(&real, "net", "1.0.0", Some(&alice));
    let fake = scratch.0.join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    git(&fake, &["init", "-q"]);
    signed_release(&fake, "net", "2.0.0", Some(&mallory));

    let index = scratch.0.join("index");
    std::fs::create_dir_all(index.join("packs")).unwrap();
    git(&index, &["init", "-q"]);
    std::fs::write(index.join("index.toml"), "[index]\nformat = 1\n").unwrap();
    let entry = |repository: &Path, key: &str| {
        format!(
            "name = \"net\"\ndescription = \"Network.\"\ngit = 'file://{}'\nkeys = [\"{}\"]\n",
            repository.display(),
            key.trim()
        )
    };
    std::fs::write(index.join("packs/net.toml"), entry(&real, &alice_public)).unwrap();
    git(&index, &["add", "-A"]);
    git(&index, &["commit", "-q", "-m", "index"]);

    let store = Store::open(scratch.0.join("home"));
    std::fs::create_dir_all(store.root()).unwrap();
    std::fs::write(
        store.root().join("config.toml"),
        format!("index = 'file://{}'\n", index.display()),
    )
    .unwrap();
    store.update_index().unwrap();
    store.add("net", Policy::default()).unwrap();

    // Whoever changes the entry to another repository and key can't
    // replace the pack that alice signed.
    std::fs::write(index.join("packs/net.toml"), entry(&fake, &mallory_public)).unwrap();
    git(&index, &["commit", "-q", "-a", "-m", "change"]);
    store.update_index().unwrap();
    let error = store.add("net", Policy::default()).unwrap_err().to_string();
    assert!(
        error.contains("but the installed version was signed by"),
        "{error}"
    );

    // A signature that disappears after installation is noticed.
    std::fs::remove_file(store.root().join("packs/net/pack.sig")).unwrap();
    let verified = store.verify_installed().unwrap();
    assert!(
        matches!(&verified[0].result, Err(problem) if problem.contains("signature is missing")),
        "{verified:?}"
    );
}
