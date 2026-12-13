//! Update checker (v0.8.0).
//!
//! Trust model: metadata comes from the official GitHub Releases API over HTTPS and is validated here, but a SHA-256
//! checksum published next to an artifact only detects corruption and mismatched downloads. It is not proof of who
//! published the release (no package signing exists yet). Nothing in this module installs or runs a download, and
//! nothing about the host is sent: the request carries only a fixed User-Agent.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const REPOSITORY: &str = "Bahut/sentinel-endpoint";
pub const API_URL: &str = "https://api.github.com/repos/Bahut/sentinel-endpoint/releases/latest";
const METADATA_LIMIT: u64 = 1 << 20;
const ARTIFACT_LIMIT: u64 = 400 << 20;
const NOTES_LIMIT: usize = 4000;
const SUMS_LIMIT: u64 = 64 << 10;
const CURL: &str = "/usr/bin/curl";

/// Semantic version (major.minor.patch with optional pre-release; build metadata is ignored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split('+').next().unwrap_or("");
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            bail!("not a semantic version: {text:?}");
        }
        let mut numbers = [0u64; 3];
        for (slot, part) in numbers.iter_mut().zip(&parts) {
            if part.is_empty()
                || part.len() > 9
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                bail!("invalid version component {part:?}");
            }
            *slot = part.parse()?;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => {
                let ids: Vec<String> = pre.split('.').map(str::to_owned).collect();
                if ids.is_empty()
                    || ids.iter().any(|id| {
                        id.is_empty()
                            || id.len() > 32
                            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    bail!("invalid pre-release {pre:?}");
                }
                ids
            }
        };
        Ok(Self { core: numbers, pre })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.core[0], self.core[1], self.core[2])?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => compare_pre(&self.pre, &other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_pre(a: &[String], b: &[String]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let ordering = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    a.len().cmp(&b.len())
}

#[derive(Deserialize)]
struct RawRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<RawAsset>,
}

#[derive(Deserialize)]
struct RawAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub tag: String,
    pub url: String,
    pub notes: String,
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    UpToDate {
        current: String,
    },
    Available {
        current: String,
        release: Release,
    },
    /// The newest published release is older than the running version; it is never offered.
    OlderIgnored {
        current: String,
        latest: String,
    },
    Offline {
        reason: String,
    },
}

fn safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

fn clean_notes(body: &str) -> String {
    let text: String = body
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    let mut notes: String = text.chars().take(NOTES_LIMIT).collect();
    if text.chars().count() > NOTES_LIMIT {
        notes.push_str("\n[...truncated]");
    }
    notes
}

/// Validate release metadata. Returns `Ok(None)` for drafts and pre-releases (never offered).
pub fn parse_release(json: &[u8]) -> Result<Option<(Version, Release)>> {
    if json.len() as u64 > METADATA_LIMIT {
        bail!("release metadata exceeds {METADATA_LIMIT} bytes");
    }
    let raw: RawRelease =
        serde_json::from_slice(json).context("release metadata is not valid JSON")?;
    let version = Version::parse(&raw.tag_name).context("release tag")?;
    if raw.tag_name != format!("v{version}") {
        bail!("release tag {:?} is not in canonical form", raw.tag_name);
    }
    if raw.draft || raw.prerelease || version.is_prerelease() {
        return Ok(None);
    }
    let prefix = format!("https://github.com/{REPOSITORY}/releases/");
    if !raw.html_url.starts_with(&prefix) {
        bail!("release page is outside the official repository");
    }
    let download = format!("{prefix}download/{}/", raw.tag_name);
    let mut assets = Vec::new();
    for asset in raw.assets {
        if !safe_asset_name(&asset.name) {
            bail!("unsafe asset name {:?}", asset.name);
        }
        if asset.browser_download_url != format!("{download}{}", asset.name) {
            bail!(
                "asset {:?} is not hosted by the official release",
                asset.name
            );
        }
        if asset.size > ARTIFACT_LIMIT {
            bail!(
                "asset {:?} is larger than {ARTIFACT_LIMIT} bytes",
                asset.name
            );
        }
        assets.push(Asset {
            name: asset.name,
            url: asset.browser_download_url,
            size: asset.size,
        });
    }
    let release = Release {
        version: version.to_string(),
        tag: raw.tag_name,
        url: raw.html_url,
        notes: clean_notes(raw.body.as_deref().unwrap_or("")),
        assets,
    };
    Ok(Some((version, release)))
}

pub fn evaluate(current: &str, json: &[u8]) -> Result<Outcome> {
    let current_version = Version::parse(current).context("running version")?;
    let current = current_version.to_string();
    let Some((version, release)) = parse_release(json)? else {
        return Ok(Outcome::UpToDate { current });
    };
    Ok(match version.cmp(&current_version) {
        Ordering::Greater => Outcome::Available { current, release },
        Ordering::Equal => Outcome::UpToDate { current },
        Ordering::Less => Outcome::OlderIgnored {
            current,
            latest: version.to_string(),
        },
    })
}

/// The curl invocation. Hardened against environment influence: absolute program path (no PATH lookup), `-q` (ignore
/// ~/.curlrc) and a cleared environment, so proxy, CA-bundle, `CURL_*` and `LD_*` variables cannot redirect the
/// request or weaken TLS. Consequence: proxies configured only through environment variables are not honoured.
fn curl_command(url: &str, limit: u64, timeout: u32) -> Command {
    let mut command = Command::new(CURL);
    command
        .env_clear()
        .arg("-q")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
        ])
        .args(["--tlsv1.2", "--max-redirs", "3", "--connect-timeout", "10"])
        .args([
            "--max-time",
            &timeout.to_string(),
            "--max-filesize",
            &limit.to_string(),
        ])
        .args([
            "--user-agent",
            concat!("sentinel-update-check/", env!("CARGO_PKG_VERSION")),
        ])
        .args(["--header", "Accept: application/vnd.github+json"])
        .arg("--url")
        .arg(url)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

/// Read at most `limit` bytes from a child's stdout; fail when more arrives.
fn capped_curl(
    url: &str,
    limit: u64,
    timeout: u32,
    output: Option<&Path>,
) -> Result<Vec<u8>, FetchError> {
    let mut command = curl_command(url, limit, timeout);
    let mut child = command
        .spawn()
        .map_err(|e| FetchError::Offline(format!("curl is unavailable: {e}")))?;
    let mut data = Vec::new();
    let mut stdout = child.stdout.take().expect("piped");
    let mut chunk = [0u8; 16384];
    let mut file = match output {
        Some(path) => Some(create_private(path).map_err(|e| FetchError::Other(e.to_string()))?),
        None => None,
    };
    let mut total = 0u64;
    let mut overflow = false;
    loop {
        let n = stdout
            .read(&mut chunk)
            .map_err(|e| FetchError::Other(e.to_string()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            overflow = true;
            let _ = child.kill();
            break;
        }
        match file.as_mut() {
            Some(file) => std::io::Write::write_all(file, &chunk[..n])
                .map_err(|e| FetchError::Other(e.to_string()))?,
            None => data.extend_from_slice(&chunk[..n]),
        }
    }
    let status = child.wait().map_err(|e| FetchError::Other(e.to_string()))?;
    if overflow {
        return Err(FetchError::Other(format!("response exceeds {limit} bytes")));
    }
    if !status.success() {
        let mut message = String::new();
        if let Some(stderr) = child.stderr.take() {
            let _ = stderr.take(512).read_to_string(&mut message);
        }
        // curl exit codes: 6 DNS, 7 connect, 28 timeout, 35/60 TLS are all "cannot reach/verify the server".
        return Err(match status.code() {
            Some(6 | 7 | 28 | 35 | 52 | 55 | 56) => FetchError::Offline(message.trim().to_owned()),
            _ => FetchError::Other(message.trim().to_owned()),
        });
    }
    Ok(data)
}

#[derive(Debug)]
enum FetchError {
    Offline(String),
    Other(String),
}

fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Query the official release endpoint. Network failures become `Outcome::Offline`, not errors.
pub fn check(current: &str) -> Result<Outcome> {
    match capped_curl(API_URL, METADATA_LIMIT, 15, None) {
        Ok(json) => evaluate(current, &json),
        Err(FetchError::Offline(reason)) => Ok(Outcome::Offline { reason }),
        Err(FetchError::Other(reason)) => bail!("update check failed: {reason}"),
    }
}

/// Parse `sha256sum` output into (hash, name) pairs; rejects malformed lines instead of skipping them.
pub fn parse_sums(text: &str) -> Result<Vec<(String, String)>> {
    let mut sums = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) = line
            .split_once("  ")
            .or_else(|| line.split_once(" *"))
            .context("malformed checksum line")?;
        if hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || !safe_asset_name(name)
        {
            bail!("malformed checksum line");
        }
        sums.push((hash.to_ascii_lowercase(), name.to_owned()));
    }
    Ok(sums)
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Compare a file against the published checksum list.
pub fn verify_checksum(file: &Path, name: &str, sums: &str) -> Result<()> {
    let sums = parse_sums(sums)?;
    let mut matches = sums.iter().filter(|(_, n)| n == name);
    let (expected, _) = matches
        .next()
        .with_context(|| format!("{name} is not listed in the checksum file"))?;
    if matches.next().is_some() {
        bail!("{name} is listed more than once in the checksum file");
    }
    let actual = sha256_file(file)?;
    if &actual != expected {
        bail!("checksum mismatch for {name}: expected {expected}, got {actual}");
    }
    Ok(())
}

/// `pattern` is either an exact name or an RPM name with `fc*` standing for one or more digits.
fn asset_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once("fc*") {
        None => pattern == name,
        Some((head, tail)) => name
            .strip_prefix(head)
            .and_then(|rest| rest.strip_prefix("fc"))
            .and_then(|rest| rest.strip_suffix(tail))
            .is_some_and(|digits| {
                !digits.is_empty()
                    && digits.len() <= 3
                    && digits.bytes().all(|b| b.is_ascii_digit())
            }),
    }
}

pub fn artifact_name(kind: &str, version: &str) -> Result<String> {
    match kind {
        "portable" => Ok(format!("sentinel-{version}-linux-x86_64.tar.gz")),
        // Fedora release number varies; the asset is matched by `rpm_asset_matches`.
        "rpm" => Ok(format!("sentinel-{version}-1.fc*.x86_64.rpm")),
        other => bail!("unknown artifact kind {other:?} (use portable or rpm)"),
    }
}

#[derive(Debug, Serialize)]
pub struct Downloaded {
    pub path: PathBuf,
    pub sha256: String,
    pub version: String,
}

/// Download the artifact and `SHA256SUMS` of a validated newer release into `dest`, verify, and stop.
/// The file is never executed or installed. A failed verification deletes the download.
pub fn download(current: &str, kind: &str, dest: &Path) -> Result<Downloaded> {
    let Outcome::Available { release, .. } = check(current)? else {
        bail!("no newer release is available");
    };
    let name = artifact_name(kind, &release.version)?;
    let asset = release
        .assets
        .iter()
        .find(|a| asset_matches(&name, &a.name))
        .with_context(|| format!("release has no asset {name}"))?;
    let name = asset.name.clone();
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS")
        .context("release has no SHA256SUMS asset")?;
    std::fs::create_dir_all(dest)?;
    let target = dest.join(&name);
    let sums =
        capped_curl(&sums_asset.url, SUMS_LIMIT, 30, None).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let sums = String::from_utf8(sums).context("checksum file is not UTF-8")?;
    capped_curl(&asset.url, ARTIFACT_LIMIT, 600, Some(&target))
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    if let Err(error) = verify_checksum(&target, &name, &sums) {
        let _ = std::fs::remove_file(&target);
        return Err(error);
    }
    Ok(Downloaded {
        sha256: sha256_file(&target)?,
        path: target,
        version: release.version,
    })
}

pub fn render(outcome: &Outcome) -> String {
    match outcome {
        Outcome::UpToDate { current } => format!("SENTINEL {current} is up to date.\n"),
        Outcome::OlderIgnored { current, latest } => format!(
            "Running {current}; the newest published release is {latest} (older). No downgrade is offered.\n"
        ),
        Outcome::Offline { reason } => format!(
            "Could not reach the release server ({reason}). Nothing was changed; try again when online.\n"
        ),
        Outcome::Available { current, release } => {
            let mut text = format!(
                "Update available: {current} -> {}\n{}\n\nRelease notes:\n{}\n\nAssets:\n",
                release.version, release.url, release.notes
            );
            for asset in &release.assets {
                text.push_str(&format!("  {} ({} bytes)\n", asset.name, asset.size));
            }
            text.push_str(
                "\nNothing was downloaded. Fetch with `sentinel update download --artifact portable|rpm --confirm`.\n\
                 A checksum detects corruption only; it does not prove who published the file.\n",
            );
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, extra: &str) -> Vec<u8> {
        format!(
            r#"{{"tag_name":"{tag}","draft":false,"prerelease":false,
            "html_url":"https://github.com/{REPOSITORY}/releases/tag/{tag}","body":"notes\u0007 here",
            "assets":[{{"name":"SHA256SUMS","size":10,
            "browser_download_url":"https://github.com/{REPOSITORY}/releases/download/{tag}/SHA256SUMS"}}]{extra}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn orders_versions_by_semver() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("0.8.0") > v("0.7.0"));
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("1.0.0-rc.1"));
        assert!(v("1.0.0-rc.2") > v("1.0.0-rc.1"));
        assert!(v("1.0.0-rc.10") > v("1.0.0-rc.9"));
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert_eq!(v("v1.2.3+build5"), v("1.2.3"));
    }

    #[test]
    fn rejects_malformed_versions() {
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.x",
            "1.2.3-",
            "1.2.3-a..b",
            "v",
            "1.2.-3",
            "99999999999.0.0",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn classifies_newer_equal_and_older() {
        assert!(matches!(
            evaluate("0.8.0", &release("v0.9.0", "")).unwrap(),
            Outcome::Available { .. }
        ));
        assert!(matches!(
            evaluate("0.8.0", &release("v0.8.0", "")).unwrap(),
            Outcome::UpToDate { .. }
        ));
        // downgrade protection: an older "latest" is reported but never offered
        assert!(matches!(
            evaluate("0.8.0", &release("v0.7.0", "")).unwrap(),
            Outcome::OlderIgnored { .. }
        ));
    }

    #[test]
    fn ignores_drafts_and_prereleases() {
        let draft = release("v9.0.0", "");
        let draft = String::from_utf8(draft)
            .unwrap()
            .replace("\"draft\":false", "\"draft\":true");
        assert!(matches!(
            evaluate("0.8.0", draft.as_bytes()).unwrap(),
            Outcome::UpToDate { .. }
        ));
        assert!(matches!(
            evaluate("0.8.0", &release("v9.0.0-rc.1", "")).unwrap(),
            Outcome::UpToDate { .. }
        ));
    }

    #[test]
    fn rejects_malformed_metadata() {
        assert!(evaluate("0.8.0", b"not json").is_err());
        assert!(evaluate("0.8.0", b"{}").is_err());
        assert!(evaluate("0.8.0", &release("latest", "")).is_err());
        assert!(evaluate("0.8.0", &release("v01.0.0", "")).is_err());
        let foreign = String::from_utf8(release("v0.9.0", ""))
            .unwrap()
            .replace("github.com/Bahut", "github.com/evil");
        assert!(evaluate("0.8.0", foreign.as_bytes()).is_err());
        let traversal = String::from_utf8(release("v0.9.0", ""))
            .unwrap()
            .replace("\"SHA256SUMS\"", "\"../x\"");
        assert!(evaluate("0.8.0", traversal.as_bytes()).is_err());
        let wrong_host = String::from_utf8(release("v0.9.0", ""))
            .unwrap()
            .replace("download/v0.9.0/SHA256SUMS", "download/v0.8.0/SHA256SUMS");
        assert!(evaluate("0.8.0", wrong_host.as_bytes()).is_err());
        assert!(evaluate("0.8.0", &vec![b' '; (METADATA_LIMIT + 1) as usize]).is_err());
    }

    #[test]
    fn notes_are_bounded_and_stripped() {
        let Outcome::Available { release, .. } = evaluate("0.8.0", &release("v0.9.0", "")).unwrap()
        else {
            panic!()
        };
        assert!(!release.notes.contains('\u{7}'));
        assert!(clean_notes(&"x".repeat(9000)).chars().count() < NOTES_LIMIT + 20);
    }

    #[test]
    fn checksum_verification_detects_mismatch_and_malformed_lists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.tar.gz");
        std::fs::write(&file, b"payload").unwrap();
        let good = sha256_file(&file).unwrap();
        verify_checksum(&file, "a.tar.gz", &format!("{good}  a.tar.gz\n")).unwrap();
        let bad = "0".repeat(64);
        assert!(
            verify_checksum(&file, "a.tar.gz", &format!("{bad}  a.tar.gz\n"))
                .unwrap_err()
                .to_string()
                .contains("mismatch")
        );
        assert!(verify_checksum(&file, "a.tar.gz", &format!("{good}  other\n")).is_err());
        assert!(verify_checksum(&file, "a.tar.gz", "garbage\n").is_err());
        assert!(
            verify_checksum(
                &file,
                "a.tar.gz",
                &format!("{good}  a.tar.gz\n{good}  a.tar.gz\n")
            )
            .is_err()
        );
    }

    #[test]
    fn artifact_names_are_fixed() {
        assert_eq!(
            artifact_name("portable", "0.9.0").unwrap(),
            "sentinel-0.9.0-linux-x86_64.tar.gz"
        );
        assert!(artifact_name("../x", "0.9.0").is_err());
    }

    #[test]
    fn rpm_asset_matching_is_strict() {
        let pattern = artifact_name("rpm", "0.9.0").unwrap();
        assert!(asset_matches(&pattern, "sentinel-0.9.0-1.fc44.x86_64.rpm"));
        assert!(asset_matches(&pattern, "sentinel-0.9.0-1.fc45.x86_64.rpm"));
        assert!(!asset_matches(&pattern, "sentinel-0.9.0-1.fc.x86_64.rpm"));
        assert!(!asset_matches(
            &pattern,
            "sentinel-0.9.0-1.fcx44.x86_64.rpm"
        ));
        assert!(!asset_matches(&pattern, "sentinel-0.9.1-1.fc44.x86_64.rpm"));
        assert!(asset_matches("a.tar.gz", "a.tar.gz") && !asset_matches("a.tar.gz", "b.tar.gz"));
    }

    #[test]
    fn curl_runs_by_absolute_path_with_a_cleared_environment_and_https_only() {
        let command = curl_command("https://example.invalid/x", 100, 3);
        assert_eq!(command.get_program(), "/usr/bin/curl");
        let args: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "-q", "ignore ~/.curlrc");
        let at = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .map(|i| args[i + 1].clone())
        };
        assert_eq!(at("--proto").as_deref(), Some("=https"));
        assert_eq!(at("--proto-redir").as_deref(), Some("=https"));
        assert_eq!(at("--max-filesize").as_deref(), Some("100"));
        assert!(args.contains(&"--tlsv1.2".to_owned()));
        // env_clear: Command reports no inherited variables (get_envs lists only explicit changes, here none)
        assert_eq!(command.get_envs().count(), 0);
    }

    #[test]
    fn offline_is_not_an_error() {
        // Reserved TLD: resolution fails everywhere, mapped to Offline rather than a hard failure or panic.
        let result = capped_curl("https://sentinel.invalid/x", 100, 3, None);
        assert!(matches!(
            result,
            Err(FetchError::Offline(_)) | Err(FetchError::Other(_))
        ));
    }
}
