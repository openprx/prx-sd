//! The two requests of a signature update: the latest commit and the
//! tarball download, both capped and cancellable.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use super::UpdateEvent;
use crate::error::{Operation, Refusal, SdkError};
use crate::job::CancelToken;
use crate::settings::is_loopback;

/// User agent; the GitHub API requires one.
const USER_AGENT: &str = "prx-sd-updater";

/// Largest accepted commits API response.
const MAX_COMMITS_RESPONSE: u64 = 1024 * 1024;

/// Longest commit message line kept, in bytes.
const MAX_MESSAGE_LINE: usize = 1024;

/// Connection set-up timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest wait for the response head or for the next body chunk.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Most redirects followed per request.
const MAX_REDIRECTS: usize = 10;

/// Minimum interval between two `Downloading` events.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// The latest commit of the signature repository.
#[derive(Debug, Clone)]
pub(super) struct RemoteCommit {
    pub sha: String,
    pub committed_at: Option<DateTime<Utc>>,
    pub message_first_line: String,
}

#[derive(Debug, Deserialize)]
struct GitHubCommit {
    sha: String,
    commit: GitHubCommitInner,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitInner {
    committer: Option<GitHubCommitter>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitter {
    date: Option<String>,
}

/// Whether a redirect target is acceptable: `https://`, or `http://` for a
/// loopback host, never with user information.
fn redirect_allowed(url: &reqwest::Url) -> bool {
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(is_loopback),
        _ => false,
    };
    scheme_ok && url.username().is_empty() && url.password().is_none()
}

/// The HTTP client of one update.
pub(super) fn client() -> Result<reqwest::Client, SdkError> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            attempt.error("too many redirects")
        } else if redirect_allowed(attempt.url()) {
            attempt.follow()
        } else {
            attempt.error("redirect to a location that is neither https nor loopback http")
        }
    });
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(policy)
        .build()
        .map_err(|e| network("failed to build the HTTP client", &e))
}

fn network(context: &str, err: &dyn std::fmt::Display) -> SdkError {
    SdkError::Network {
        context: context.to_string(),
        message: err.to_string(),
    }
}

/// Send a GET and wait for a success status.
async fn get(client: &reqwest::Client, url: &str, what: &str) -> Result<reqwest::Response, SdkError> {
    let response = tokio::time::timeout(IDLE_TIMEOUT, client.get(url).send())
        .await
        .map_err(|_| network(what, &"timed out"))?
        .map_err(|e| network(what, &e))?;
    response.error_for_status().map_err(|e| network(what, &e))
}

/// The next body chunk, with the idle timeout.
async fn next_chunk(response: &mut reqwest::Response, what: &str) -> Result<Option<impl AsRef<[u8]>>, SdkError> {
    tokio::time::timeout(IDLE_TIMEOUT, response.chunk())
        .await
        .map_err(|_| network(what, &"timed out"))?
        .map_err(|e| network(what, &e))
}

/// Whether `sha` looks like a commit id: 40 (SHA-1) or 64 (SHA-256)
/// lowercase hexadecimal digits. It is compared with and written to
/// `commit_sha`, so nothing else is accepted.
fn is_commit_id(sha: &str) -> bool {
    matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The first line of `message`, at most [`MAX_MESSAGE_LINE`] bytes, cut on a
/// character boundary.
fn first_line(message: &str) -> String {
    let line = message.lines().next().unwrap_or_default();
    let mut end = line.len().min(MAX_MESSAGE_LINE);
    while !line.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    line.get(..end).unwrap_or_default().to_string()
}

/// Ask the commits endpoint for the latest commit.
pub(super) async fn latest_commit(client: &reqwest::Client, url: &str) -> Result<RemoteCommit, SdkError> {
    const WHAT: &str = "failed to fetch the latest signature commit";
    let mut response = get(client, url, WHAT).await?;
    if response.content_length().is_some_and(|len| len > MAX_COMMITS_RESPONSE) {
        return Err(network(WHAT, &"response too large"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = next_chunk(&mut response, WHAT).await? {
        let chunk = chunk.as_ref();
        if u64::try_from(body.len().saturating_add(chunk.len())).unwrap_or(u64::MAX) > MAX_COMMITS_RESPONSE {
            return Err(network(WHAT, &"response too large"));
        }
        body.extend_from_slice(chunk);
    }
    let commits: Vec<GitHubCommit> = serde_json::from_slice(&body).map_err(|e| SdkError::Corrupt {
        what: "signature commit list",
        detail: e.to_string(),
    })?;
    let latest = commits.into_iter().next().ok_or_else(|| SdkError::Corrupt {
        what: "signature commit list",
        detail: "no commits".to_string(),
    })?;
    if !is_commit_id(&latest.sha) {
        return Err(SdkError::Corrupt {
            what: "signature commit list",
            detail: "the commit id is not 40 or 64 lowercase hexadecimal digits".to_string(),
        });
    }
    let committed_at = latest
        .commit
        .committer
        .and_then(|c| c.date)
        .and_then(|d| DateTime::parse_from_rfc3339(&d).ok())
        .map(|d| d.with_timezone(&Utc));
    Ok(RemoteCommit {
        sha: latest.sha,
        committed_at,
        message_first_line: first_line(&latest.commit.message),
    })
}

const fn too_large() -> SdkError {
    SdkError::Refused {
        reason: Refusal::ArchiveTooLarge,
        path: None,
        detail: None,
    }
}

/// Download the tarball into `file`, at most `max` bytes, with `Downloading`
/// events at most every 100 ms. Returns the number of bytes written.
pub(super) async fn download(
    client: &reqwest::Client,
    url: &str,
    file: std::fs::File,
    max: u64,
    events: &mpsc::Sender<UpdateEvent>,
    cancel: &CancelToken,
) -> Result<u64, SdkError> {
    const WHAT: &str = "failed to download the signature archive";
    let mut response = tokio::select! {
        response = get(client, url, WHAT) => response?,
        () = cancel.cancelled() => return Err(SdkError::Cancelled),
    };
    let total = response.content_length();
    if total.is_some_and(|len| len > max) {
        return Err(too_large());
    }
    let _ = events.send(UpdateEvent::Downloading { received: 0, total }).await;
    let mut last_event = Instant::now();
    let mut file = tokio::fs::File::from_std(file);
    let mut received: u64 = 0;
    loop {
        let chunk = tokio::select! {
            chunk = next_chunk(&mut response, WHAT) => chunk?,
            () = cancel.cancelled() => return Err(SdkError::Cancelled),
        };
        let Some(chunk) = chunk else { break };
        let chunk = chunk.as_ref();
        received = received.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if received > max {
            return Err(too_large());
        }
        file.write_all(chunk).await.map_err(|e| {
            SdkError::io(
                "failed to write the signature archive",
                e,
                Operation::WriteDataDir,
                None,
            )
        })?;
        if last_event.elapsed() >= PROGRESS_INTERVAL {
            last_event = Instant::now();
            let _ = events.send(UpdateEvent::Downloading { received, total }).await;
        }
    }
    file.flush().await.map_err(|e| {
        SdkError::io(
            "failed to write the signature archive",
            e,
            Operation::WriteDataDir,
            None,
        )
    })?;
    Ok(received)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_ids_are_strict_hex() {
        assert!(is_commit_id(&"a".repeat(40)));
        assert!(is_commit_id(&"0".repeat(64)));
        assert!(!is_commit_id(&"A".repeat(40)));
        assert!(!is_commit_id(&"a".repeat(41)));
        assert!(!is_commit_id("../../etc/passwd"));
        assert!(!is_commit_id(""));
    }

    #[test]
    fn first_line_is_bounded_and_keeps_characters_whole() {
        assert_eq!(first_line("one\ntwo"), "one");
        assert_eq!(first_line(""), "");
        let long = "\u{4e2d}".repeat(1000);
        let cut = first_line(&long);
        assert!(cut.len() <= MAX_MESSAGE_LINE);
        assert!(cut.chars().all(|c| c == '\u{4e2d}'));
    }

    #[test]
    fn redirects_only_to_https_or_loopback_http() {
        let ok = |u: &str| redirect_allowed(&reqwest::Url::parse(u).unwrap());
        assert!(ok("https://codeload.github.com/x"));
        assert!(ok("http://127.0.0.1:8080/x"));
        assert!(ok("http://localhost/x"));
        assert!(!ok("http://example.org/x"));
        assert!(!ok("file:///etc/passwd"));
        assert!(!ok("https://u:p@example.org/x"));
    }
}
