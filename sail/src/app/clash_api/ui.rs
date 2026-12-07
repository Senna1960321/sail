//! `/ui/`: a dashboard's files, from `external_ui`, as Mihomo and sing-box
//! serve them, without the secret (the dashboard asks for it).

use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};

use super::{ApiError, Clash};
#[cfg(feature = "http-client")]
use tracing::warn;

/// Maximum size of a single static dashboard asset served from `/ui/*`.
const MAX_UI_FILE_BYTES: u64 = 16 << 20;
/// Marker file placed inside dashboard directories unpacked by sail, so
/// `/upgrade/ui` never deletes a non-empty user directory it does not own.
pub(crate) const MANAGED_UI_MARKER: &str = ".sail-managed-ui";

pub(super) async fn redirect() -> Redirect {
    Redirect::permanent("/ui/")
}

pub(super) async fn file(State(clash): State<Arc<Clash>>, path: Option<Path<String>>) -> Response {
    let Some(root) = clash.ui.clone() else {
        return ApiError::not_found().into_response();
    };
    let wanted = path.map(|Path(p)| p).unwrap_or_default();
    match crate::runtime::scope::spawn_blocking("clash ui read", move || {
        read_regular_file(&root, &wanted)
    })
    .await
    .ok()
    .flatten()
    {
        Some((file, body)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, content_type(&file))],
            body,
        )
            .into_response(),
        None => ApiError::not_found().into_response(),
    }
}

/// Pure lexical containment check under `root`, used before filesystem
/// checks and in unit tests.
fn resolve(root: &FsPath, wanted: &str) -> Option<PathBuf> {
    let mut file = root.to_path_buf();
    for part in FsPath::new(wanted.trim_start_matches('/')).components() {
        match part {
            Component::Normal(part) if part != MANAGED_UI_MARKER => file.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if file.is_dir() {
        file.push("index.html");
    }
    Some(file)
}

/// Resolves and reads `wanted` under `root`, rejecting any symbolic link
/// along `root` or its descendants, any non-regular file, and any file
/// larger than `MAX_UI_FILE_BYTES`.
fn read_regular_file(root: &FsPath, wanted: &str) -> Option<(PathBuf, Vec<u8>)> {
    use std::io::Read;

    let _ = resolve(root, wanted)?;
    let root_meta = std::fs::symlink_metadata(root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for part in FsPath::new(wanted.trim_start_matches('/')).components() {
        match part {
            Component::Normal(part) => {
                if part == MANAGED_UI_MARKER {
                    return None;
                }
                cur.push(part);
                let meta = std::fs::symlink_metadata(&cur).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    let mut meta = std::fs::symlink_metadata(&cur).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.file_type().is_dir() {
        cur.push("index.html");
        meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    if !meta.file_type().is_file() || meta.len() > MAX_UI_FILE_BYTES {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&cur).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_UI_FILE_BYTES {
        return None;
    }
    let mut body = Vec::with_capacity(opened_meta.len() as usize);
    file.take(MAX_UI_FILE_BYTES + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() as u64 > MAX_UI_FILE_BYTES {
        return None;
    }
    Some((cur, body))
}

fn content_type(file: &FsPath) -> &'static str {
    match file
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// How long the dashboard's download may take, and how large it may be:
/// metacubexd's ZIP is some 5 MiB.
#[cfg(feature = "http-client")]
const DOWNLOAD: crate::app::http::Limits = crate::app::http::Limits {
    timeout: std::time::Duration::from_secs(120),
    max_body: 64 << 20,
    max_body_is: "the most a dashboard may be",
};

/// Whether `root` has nothing to serve: missing, or empty.
#[cfg(feature = "http-client")]
fn is_empty(root: &FsPath) -> bool {
    std::fs::read_dir(root).map_or(true, |mut entries| entries.next().is_none())
}

/// Downloads the dashboard into an `external_ui` with nothing in it, as
/// sing-box does at start.
#[cfg(feature = "http-client")]
pub(super) async fn download_if_empty(clash: &Clash) {
    let Some(root) = &clash.ui else {
        return;
    };
    if !is_empty(root) {
        return;
    }
    if clash.ui_url.is_none() {
        warn!(
            "clash_api: external_ui {} is empty, and no dashboard is downloaded into it: \
             external_ui_download_url is unset",
            root.display()
        );
        return;
    }
    if let Err(e) = download(clash).await {
        warn!("clash_api: dashboard not downloaded: {:#}", e);
    }
}

/// Downloads the dashboard, a ZIP, and puts its files in place of those in
/// `external_ui`, all at once.
#[cfg(feature = "http-client")]
pub(super) async fn download(clash: &Clash) -> anyhow::Result<()> {
    use crate::app::http;
    use anyhow::anyhow;

    let _one = clash.ui_downloading.lock().await;
    let root = clash
        .ui
        .clone()
        .ok_or_else(|| anyhow!("external_ui is unset"))?;
    let url = clash
        .ui_url
        .as_deref()
        .ok_or_else(|| anyhow!("external_ui_download_url is unset"))?;
    let dispatcher = clash
        .rm
        .dispatcher()
        .ok_or_else(|| anyhow!("the instance is stopping"))?;
    let via = http::Via::Outbound(match &clash.ui_detour {
        Some(detour) => detour.clone(),
        None => dispatcher
            .default_outbound()
            .ok_or_else(|| anyhow!("no outbound to download through"))?,
    });
    let conn = http::Conn {
        dispatcher: Some(&dispatcher),
        dns: dispatcher.dns_client(),
        env: dispatcher.env(),
    };
    let data = match http::get_with(&conn, &via, &[], url, None, DOWNLOAD).await? {
        http::Response::Body { data, .. } => data,
        http::Response::NotModified => return Err(anyhow!("304 Not Modified, unasked")),
    };
    let files = super::zip::files(&data)?;
    if !files.iter().any(|(p, _)| p == FsPath::new("index.html")) {
        return Err(anyhow!("no index.html in the archive"));
    }
    let count = files.len();
    let placed = root.clone();
    crate::runtime::scope::spawn_blocking("clash ui place", move || place(&placed, files))
        .await
        .map_err(|e| anyhow!("{}", e))??;
    tracing::info!(
        "clash_api: dashboard downloaded into {}, {} files",
        root.display(),
        count
    );
    Ok(())
}

#[cfg(feature = "http-client")]
fn has_managed_marker(root: &FsPath) -> bool {
    std::fs::symlink_metadata(root.join(MANAGED_UI_MARKER))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

#[cfg(feature = "http-client")]
fn remove_staging_path(path: &FsPath) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            let _ = std::fs::remove_file(path);
        } else {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// Writes `files` beside `root`, then puts them in its place.
#[cfg(feature = "http-client")]
fn place(root: &FsPath, files: Vec<(PathBuf, Vec<u8>)>) -> anyhow::Result<()> {
    use anyhow::Context;
    let name = root
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{}: not a directory", root.display()))?
        .to_string_lossy();
    let root_exists = match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("{}: refuses to replace a symbolic link", root.display());
            }
            if !meta.file_type().is_dir() {
                anyhow::bail!("{}: not a directory", root.display());
            }
            if !is_empty(root) && !has_managed_marker(root) {
                anyhow::bail!(
                    "{}: directory is not empty and was not created by sail (missing {})",
                    root.display(),
                    MANAGED_UI_MARKER
                );
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| root.display().to_string()),
    };
    if let Some(parent) = root.parent() {
        crate::common::path::create_private_dirs(parent)
            .with_context(|| parent.display().to_string())?;
    }
    let fresh = root.with_file_name(format!(".{}.new", name));
    let old = root.with_file_name(format!(".{}.old", name));
    remove_staging_path(&fresh);
    remove_staging_path(&old);
    crate::common::path::create_private_dirs(&fresh)
        .with_context(|| fresh.display().to_string())?;
    for (path, body) in files {
        if path == FsPath::new(MANAGED_UI_MARKER) {
            continue;
        }
        let path = fresh.join(path);
        if let Some(dir) = path.parent() {
            crate::common::path::create_private_dirs(dir)
                .with_context(|| dir.display().to_string())?;
        }
        crate::common::path::write_private_new(&path, &body)
            .with_context(|| path.display().to_string())?;
    }
    crate::common::path::write_private_new(&fresh.join(MANAGED_UI_MARKER), b"sail-managed-ui\n")
        .with_context(|| fresh.join(MANAGED_UI_MARKER).display().to_string())?;
    if root_exists {
        let meta = std::fs::symlink_metadata(root).with_context(|| root.display().to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            anyhow::bail!("{}: refuses to replace non-directory", root.display());
        }
        std::fs::rename(root, &old).with_context(|| root.display().to_string())?;
    }
    std::fs::rename(&fresh, root).with_context(|| root.display().to_string())?;
    remove_staging_path(&old);
    Ok(())
}

/// Mihomo's `/upgrade/ui`: downloads the dashboard again.
pub(super) async fn upgrade(State(clash): State<Arc<Clash>>) -> Result<StatusCode, ApiError> {
    #[cfg(feature = "http-client")]
    {
        download(&clash)
            .await
            .map(|()| StatusCode::NO_CONTENT)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)))
    }
    #[cfg(not(feature = "http-client"))]
    {
        let _ = clash;
        Err(ApiError::bad_request(
            "not downloaded: sail is built without the http-client feature",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_stays_under_the_root() {
        let root = FsPath::new("/srv/ui");
        assert_eq!(
            resolve(root, "assets/app.js"),
            Some(PathBuf::from("/srv/ui/assets/app.js"))
        );
        assert_eq!(resolve(root, "../etc/passwd"), None);
        assert_eq!(resolve(root, "a/../../b"), None);
        assert_eq!(resolve(root, MANAGED_UI_MARKER), None);
    }

    #[cfg(unix)]
    #[test]
    fn ui_rejects_symlinks_and_protects_unmanaged_directories() {
        let dir = std::env::temp_dir().join(format!(
            "sail-ui-hardening-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.join("secret.txt");
        std::fs::write(&outside, b"outside").unwrap();
        std::fs::write(root.join("index.html"), b"<h1>ok</h1>").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("leak.txt")).unwrap();

        assert_eq!(
            read_regular_file(&root, "index.html").map(|(_, b)| b),
            Some(b"<h1>ok</h1>".to_vec())
        );
        assert!(read_regular_file(&root, "leak.txt").is_none());

        #[cfg(feature = "http-client")]
        {
            // Non-empty unmanaged directory (no `.sail-managed-ui`) cannot be deleted by `place`.
            let err = place(
                &root,
                vec![(PathBuf::from("index.html"), b"replaced".to_vec())],
            )
            .unwrap_err();
            assert!(err.to_string().contains(MANAGED_UI_MARKER), "{}", err);
            assert_eq!(
                std::fs::read(root.join("index.html")).unwrap(),
                b"<h1>ok</h1>"
            );

            // Fresh directory created by `place` gets `.sail-managed-ui`, can be upgraded,
            // and hides `.sail-managed-ui` from HTTP reads.
            let managed = dir.join("managed-ui");
            place(
                &managed,
                vec![(PathBuf::from("index.html"), b"v1".to_vec())],
            )
            .unwrap();
            assert!(managed.join(MANAGED_UI_MARKER).is_file());
            assert!(read_regular_file(&managed, MANAGED_UI_MARKER).is_none());
            place(
                &managed,
                vec![(PathBuf::from("index.html"), b"v2".to_vec())],
            )
            .unwrap();
            assert_eq!(std::fs::read(managed.join("index.html")).unwrap(), b"v2");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
