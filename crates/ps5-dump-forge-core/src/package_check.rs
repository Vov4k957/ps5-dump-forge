//! Read-only validation of a package already on this device.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use ps5_dump_forge_fpkg::FpkgSource;
use ps5upload_fpkg::source::SourceTree;
use ps5upload_fpkg::{PkgFile, crypto, verify};

use crate::convert::{Kind, SourceStamp};
use crate::jobs::Ctx;
use crate::{JobReport, PackageCheck, VerifyMode, VerifySummary};

pub(crate) const STAGES: &[&str] = &["scan", "verify"];

pub(crate) fn remastered_path(path: &Path) -> PathBuf {
    let mut companion = path.as_os_str().to_owned();
    companion.push(".remastered.pkg");
    PathBuf::from(companion)
}

fn asset_report(tree: &mut dyn SourceTree) -> anyhow::Result<Vec<String>> {
    let mut lines = Vec::new();
    for (name, magic) in [
        ("ampr_zstd.index", b"AMPRZPK1"),
        ("ampr_assets.index", b"AMPRPAK4"),
    ] {
        let file = tree
            .files()
            .iter()
            .find(|f| f.path.eq_ignore_ascii_case(name))
            .cloned();
        let status = match file {
            None => "absent",
            Some(f) if f.size >= 8 && tree.read_range(&f.path, 0, 8)? == magic => {
                "present, recognized header"
            }
            Some(_) => "present, unrecognized header",
        };
        lines.push(format!("{name}: {status}"));
    }
    let paths = tree
        .files()
        .iter()
        .filter(|f| {
            [
                "ampr_emu.index",
                "fakelib/libSceAmpr.sprx",
                "fakelib/libScePlayGo.sprx",
                "fakelib2/libSceAmpr.sprx",
                "fakelib2/libScePlayGo.sprx",
            ]
            .iter()
            .any(|p| f.path.eq_ignore_ascii_case(p))
        })
        .map(|f| f.path.as_str())
        .collect::<Vec<_>>();
    lines.push(format!(
        "AMPR index / emulator modules: {}",
        if paths.is_empty() {
            "absent".to_string()
        } else {
            paths.join(", ")
        }
    ));
    Ok(lines)
}

fn local_package(path: &Path) -> anyhow::Result<u64> {
    ensure!(
        !crate::remote::is_remote(path)
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pkg")),
        "choose a local .pkg file"
    );
    let info = path.symlink_metadata()?;
    ensure!(info.is_file(), "choose a regular .pkg file");
    Ok(info.len())
}

pub(crate) fn run(path: &Path, check: &PackageCheck, ctx: &Ctx) -> anyhow::Result<JobReport> {
    ctx.stages(STAGES);
    ctx.progress("scan", 0, 1);
    ctx.check()?;
    let mut bytes = local_package(path)?;
    let companion = remastered_path(path);
    let selected = SourceStamp::take(path, Kind::Pkg)?;
    let (verified, stamp) = if ps5_dump_forge_fpkg::is_patch(path) {
        bytes = local_package(&companion)
            .context("a compact patch requires its matching .pkg.remastered.pkg for this check")?;
        let stamp = SourceStamp::take(&companion, Kind::Pkg)?;
        ps5_dump_forge_fpkg::match_companion(path, &companion, ctx.cancel)?;
        if check.full {
            ps5_dump_forge_fpkg::verify_patch_blocks(path, ctx.cancel)?;
            ctx.log("verified the compact patch's stored blocks");
        }
        ctx.log(format!(
            "checking the remastered companion: {}",
            companion.display()
        ));
        (companion.as_path(), Some(stamp))
    } else {
        (path, None)
    };
    #[cfg(target_os = "freebsd")]
    ctx.watch(verified);
    let passcode = check
        .passcode
        .as_ref()
        .map_or(crypto::DEFAULT_PASSCODE, |p| p.as_str());
    ensure!(
        passcode.len() == 32 && passcode.is_ascii(),
        "the package passcode must be 32 ASCII characters"
    );
    // Reuse Forge's bounded debug-package reader to check that the package opens and that
    // its file tree can be traversed. This also rejects unsupported layouts before the sweep.
    let (files, assets) = {
        let mut source = FpkgSource::open_with_playgo(verified, Some(passcode))?;
        let files = source.files().len() as u64;
        let mut details = asset_report(&mut source)?;
        match crate::package_metadata::original_layout(&mut source) {
            Ok(Some(layout)) => {
                details.push(format!(
                    "PlayGo: {} chunks, {} scenarios",
                    layout.chunk_count(),
                    layout.scenario_count()
                ));
                if !layout.has_file_assignments() {
                    details.push("fix15 PlayGo: only chunk 0 has files".into());
                }
            }
            Ok(None) => details.push("PlayGo: incomplete source file map".into()),
            Err(e) => bail!("invalid PlayGo source metadata: {e:#}"),
        }
        if check.full {
            details.extend(crate::package_metadata::app_findings(&mut source)?);
        }
        (files, details)
    };
    ctx.progress("scan", 1, 1);
    ctx.check()?;

    let mut checks = vec![format!("package structure: {files} files listed")];
    for line in assets {
        ctx.log(&line);
        checks.push(line);
    }
    let mut checked_bytes = 0;
    ctx.progress("verify", 0, 1);
    if check.full {
        let mut progress = |done: u64, total: u64| {
            checked_bytes = done;
            ctx.progress("verify", done, total);
        };
        let report = verify::verify_file_controlled(
            PkgFile::open(verified)?,
            passcode,
            None,
            Some(ctx.cancel),
            &mut progress,
        )?;
        let mut failures = Vec::new();
        for entry in report.checks {
            let mark = if entry.ok { "OK" } else { "FAIL" };
            let line = format!("{mark} {} {}", entry.name, entry.detail);
            ctx.log(&line);
            if !entry.ok {
                failures.push(line);
            }
        }
        if let Some(first) = failures.first() {
            bail!(
                "{first} ({} package integrity check(s) failed; see the job log)",
                failures.len()
            );
        }
        checks.push(format!(
            "package digests and install metadata checked: {}",
            report.content_id
        ));
    }
    ctx.check()?;
    if let Some(stamp) = stamp {
        stamp.check()?;
    }
    selected.check()?;
    ctx.progress("verify", 1, 1);
    Ok(JobReport {
        output: verified.to_path_buf(),
        source_bytes: bytes,
        started_at_ms: 0,
        ended_at_ms: 0,
        bytes,
        files,
        checks,
        verify: VerifySummary {
            mode: if check.full {
                VerifyMode::Full
            } else {
                VerifyMode::Format
            },
            checked_bytes,
            total_bytes: checked_bytes,
            samples: 0,
            seed: 0,
        },
    })
}
