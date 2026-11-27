//! Pure-Rust on-demand scan of local Cursor / cursor-server JS bundles.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

use crate::cursor::protocol::drift::{
    mount_repair_command, InspectClient, InspectFieldChange, InspectFieldDiff, InspectReport,
    InspectRpcDiff, InspectStatus,
};

const MAX_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;
const METHODS_BLOCK_LIMIT: usize = 16 * 1024;

const RELATIVE_BUNDLES: &[&str] = &[
    "extensions/cursor-always-local/dist/main.js",
    "extensions/cursor-agent-host/dist/main.js",
    "out/vs/workbench/api/node/extensionHostProcess.js",
    "extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin/daemon.cjs",
];

const DAEMON_CORE_RPCS: &[&str] = &[
    "agent.v1.AgentService/RunSSE",
    "aiserver.v1.BidiService/BidiAppend",
    "aiserver.v1.InferenceService/RunInferenceSSE",
];

const AI_CATALOG_RPCS: &[&str] = &[
    "aiserver.v1.AiService/AvailableModels",
    "agent.v1.AgentService/GetUsableModels",
    "aiserver.v1.AiService/GetUsableModels",
];

const WATCHED_SERVICES: &[&str] = &[
    "agent.v1.AgentService",
    "aiserver.v1.BidiService",
    "aiserver.v1.AiService",
    "aiserver.v1.InferenceService",
];

const LEGACY_FALSE_RPCS: &[&str] = &["bidi.v1.BidiService/BidiAppend"];

const SCHEMA_MESSAGES: &[&str] = &[
    "BidiAppendRequest",
    "BidiRequestId",
    "RunInferenceClientMessage",
    "RunInferenceServerMessage",
    "RunInferenceRunReady",
    "RunInferencePromptModelMetadata",
    "RunInferenceSubagentModelConfig",
    "RunInferenceRunRequest",
];

struct ExpectedField {
    message: &'static str,
    field: &'static str,
    tag: u32,
    type_code: &'static str,
}

const EXPECTED_FIELDS: &[ExpectedField] = &[
    ExpectedField {
        message: "BidiAppendRequest",
        field: "data",
        tag: 1,
        type_code: "9",
    },
    ExpectedField {
        message: "BidiAppendRequest",
        field: "request_id",
        tag: 2,
        type_code: "#0",
    },
    ExpectedField {
        message: "BidiAppendRequest",
        field: "append_seqno",
        tag: 3,
        type_code: "3",
    },
    ExpectedField {
        message: "BidiAppendRequest",
        field: "data_binary",
        tag: 4,
        type_code: "12",
    },
    ExpectedField {
        message: "RunInferenceRunReady",
        field: "prompt_model_metadata",
        tag: 4,
        type_code: "#1",
    },
    ExpectedField {
        message: "RunInferenceRunReady",
        field: "accepts_subagent_model_resolution",
        tag: 14,
        type_code: "8",
    },
    ExpectedField {
        message: "RunInferenceRunReady",
        field: "config_fingerprint",
        tag: 17,
        type_code: "12",
    },
    ExpectedField {
        message: "RunInferencePromptModelMetadata",
        field: "subagent_model_config",
        tag: 49,
        type_code: "#4?",
    },
    ExpectedField {
        message: "RunInferenceRunRequest",
        field: "conversation_id",
        tag: 1,
        type_code: "9",
    },
    ExpectedField {
        message: "RunInferenceRunRequest",
        field: "requested_model",
        tag: 3,
        type_code: "#0",
    },
    ExpectedField {
        message: "RunInferenceServerMessage",
        field: "run_ready",
        tag: 2,
        type_code: "#1",
    },
    ExpectedField {
        message: "RunInferenceClientMessage",
        field: "run_request",
        tag: 1,
        type_code: "#0",
    },
    ExpectedField {
        message: "RunInferenceClientMessage",
        field: "finish_run",
        tag: 4,
        type_code: "#3",
    },
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BundleRole {
    Daemon,
    AiCatalog,
}

pub fn inspect_local(root_override: Option<&Path>) -> InspectReport {
    let compared_at_ms = now_ms();
    if let Some(root) = root_override {
        if root.is_file() {
            let client_root = nearest_commit_dir(root.parent().unwrap_or(root));
            return inspect_bundles(client_root, vec![root.to_path_buf()], compared_at_ms);
        }
        let loose = loose_bundles(root);
        if !loose.is_empty() && !is_commit_dir(root) && commit_dir_from(root).is_none() {
            return inspect_bundles(root.to_path_buf(), loose, compared_at_ms);
        }
    }
    let Some(commit_dir) = resolve_commit_dir(root_override) else {
        return unavailable(compared_at_ms, root_override.map(Path::to_path_buf));
    };
    if commit_dir.is_file() {
        let client_root = nearest_commit_dir(commit_dir.parent().unwrap_or(&commit_dir));
        return inspect_bundles(client_root, vec![commit_dir], compared_at_ms);
    }
    inspect_commit_dir(commit_dir, compared_at_ms)
}

fn inspect_commit_dir(commit_dir: PathBuf, compared_at_ms: u64) -> InspectReport {
    let bundles = discover_bundles(&commit_dir);
    inspect_bundles(commit_dir, bundles, compared_at_ms)
}

fn inspect_bundles(commit_dir: PathBuf, paths: Vec<PathBuf>, compared_at_ms: u64) -> InspectReport {
    let product = read_product(&commit_dir);
    let mut found_rpcs = BTreeSet::new();
    let mut found_fields: BTreeMap<(String, String), (u32, String)> = BTreeMap::new();
    let mut bundles = Vec::new();
    let mut roles = BTreeSet::new();
    let mut daemon_complete = false;
    for path in paths {
        if daemon_complete && bundle_role(&path) == BundleRole::Daemon {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        match scan_bundle(&path) {
            Ok(scan) => {
                roles.insert(bundle_role(&path));
                bundles.push(path.display().to_string());
                found_rpcs.extend(scan.rpcs);
                for (key, value) in scan.fields {
                    found_fields.entry(key).or_insert(value);
                }
                daemon_complete = daemon_core_complete(&found_rpcs, &found_fields);
            }
            Err(error) => {
                return InspectReport {
                    status: InspectStatus::Error,
                    client: Some(client_info(&commit_dir, product.as_ref())),
                    bundles,
                    compared_at_ms,
                    rpc: InspectRpcDiff::default(),
                    fields: InspectFieldDiff::default(),
                    repair_command: Some(mount_repair_command()),
                    error: Some(error),
                };
            }
        }
    }
    if bundles.is_empty() {
        return unavailable(compared_at_ms, Some(commit_dir));
    }
    let expected_rpcs = expected_rpcs_for_roles(&roles);
    let expect_fields = roles.contains(&BundleRole::Daemon);
    let rpc = diff_rpcs(&found_rpcs, &expected_rpcs);
    let fields = if expect_fields {
        diff_fields(&found_fields)
    } else {
        InspectFieldDiff::default()
    };
    let drifted = !rpc.missing.is_empty()
        || !rpc.added.is_empty()
        || !fields.changed.is_empty()
        || !fields.missing.is_empty();
    InspectReport {
        status: if drifted {
            InspectStatus::Drift
        } else {
            InspectStatus::Ok
        },
        client: Some(client_info(&commit_dir, product.as_ref())),
        bundles,
        compared_at_ms,
        rpc,
        fields,
        repair_command: Some(
            "support/cursor-protocol-extractor/scripts/inspect.sh\nsupport/cursor-protocol-extractor/scripts/extract.sh \"$CURSOR_ROOT\" protocols/cursor".into(),
        ),
        error: None,
    }
}

fn bundle_role(path: &Path) -> BundleRole {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "extensionHostProcess.js" {
        BundleRole::AiCatalog
    } else {
        BundleRole::Daemon
    }
}

fn expected_rpcs_for_roles(roles: &BTreeSet<BundleRole>) -> Vec<&'static str> {
    let mut expected = Vec::new();
    if roles.contains(&BundleRole::Daemon) {
        expected.extend_from_slice(DAEMON_CORE_RPCS);
    }
    if roles.contains(&BundleRole::AiCatalog) {
        expected.extend_from_slice(AI_CATALOG_RPCS);
    }
    expected
}

fn discover_bundles(commit_dir: &Path) -> Vec<PathBuf> {
    let mut bundles = Vec::new();
    for relative in RELATIVE_BUNDLES {
        let path = commit_dir.join(relative);
        if path.is_file() {
            bundles.push(path);
        }
    }
    for extra in loose_bundles(commit_dir) {
        if !bundles.iter().any(|existing| existing == &extra) {
            bundles.push(extra);
        }
    }
    bundles
}

fn loose_bundles(root: &Path) -> Vec<PathBuf> {
    let mut bundles = Vec::new();
    for name in [
        "daemon.cjs",
        "extensionHostProcess.js",
        "main.js",
        "always-local/daemon.cjs",
    ] {
        let path = root.join(name);
        if path.is_file() {
            bundles.push(path);
        }
    }
    bundles
}

fn unavailable(compared_at_ms: u64, root: Option<PathBuf>) -> InspectReport {
    InspectReport {
        status: InspectStatus::Unavailable,
        client: root.map(|path| InspectClient {
            kind: "cursor-server".into(),
            version: None,
            commit: None,
            root: path.display().to_string(),
        }),
        bundles: Vec::new(),
        compared_at_ms,
        rpc: InspectRpcDiff::default(),
        fields: InspectFieldDiff::default(),
        repair_command: Some(mount_repair_command()),
        error: Some(
            "未找到 Cursor / cursor-server JS 产物。请只读挂载 ~/.cursor-server 或传入 root。"
                .into(),
        ),
    }
}

fn resolve_commit_dir(root_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(root) = root_override {
        return commit_dir_from(root);
    }
    let mut candidates = Vec::new();
    if let Ok(root) = std::env::var("CURSOR_PROTOCOL_INSPECT_ROOT") {
        if !root.is_empty() {
            candidates.push(PathBuf::from(root));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(&home).join(".cursor-server"));
        candidates.push(PathBuf::from(&home).join(".config/Cursor"));
        candidates.push(PathBuf::from(&home).join(".local/share/cursor/resources/app"));
    }
    candidates.push(PathBuf::from("/root/.cursor-server"));
    candidates.push(PathBuf::from("/opt/Cursor/resources/app"));
    candidates.push(PathBuf::from("/usr/share/cursor/resources/app"));
    candidates.push(PathBuf::from("/Applications/Cursor.app"));
    for candidate in candidates {
        if let Some(commit) = commit_dir_from(&candidate) {
            return Some(commit);
        }
    }
    None
}

fn commit_dir_from(root: &Path) -> Option<PathBuf> {
    if !root.exists() {
        return None;
    }
    if root.is_file() {
        return Some(root.to_path_buf());
    }
    let mut found = Vec::new();
    collect_commit_dirs(root, &mut found, 0);
    for extra in [
        root.join("Contents/Resources/app"),
        root.join("Resources/app"),
    ] {
        if is_commit_dir(&extra) {
            found.push(extra);
        }
    }
    newest_among(found)
}

fn collect_commit_dirs(root: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    if is_commit_dir(root) {
        out.push(root.to_path_buf());
        return;
    }
    if depth >= 4 || !root.is_dir() {
        return;
    }
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if SKIP_WALK_DIRS.contains(&name) {
            continue;
        }
        collect_commit_dirs(&path, out, depth + 1);
    }
}

const SKIP_WALK_DIRS: &[&str] = &[
    "node_modules",
    "data",
    "extensions",
    "out",
    "resources",
    "cursor-files",
    "multiplex-server",
];

fn is_commit_dir(path: &Path) -> bool {
    path.join("product.json").is_file()
        || RELATIVE_BUNDLES
            .iter()
            .any(|relative| path.join(relative).is_file())
        || path.join("daemon.cjs").is_file()
        || path.join("extensionHostProcess.js").is_file()
}

fn newest_among(dirs: Vec<PathBuf>) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for path in dirs {
        let mtime = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(current, _)| mtime >= *current) {
            best = Some((mtime, path));
        }
    }
    best.map(|(_, path)| path)
}

fn nearest_commit_dir(start: &Path) -> PathBuf {
    let mut current = start;
    for _ in 0..8 {
        if is_commit_dir(current) {
            return current.to_path_buf();
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => break,
        }
    }
    start.to_path_buf()
}

fn read_product(commit_dir: &Path) -> Option<serde_json::Value> {
    let raw = fs::read_to_string(commit_dir.join("product.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn client_info(commit_dir: &Path, product: Option<&serde_json::Value>) -> InspectClient {
    let version = product.and_then(|value| {
        value
            .get("version")
            .and_then(|item| item.as_str())
            .map(str::to_owned)
    });
    let commit = product
        .and_then(|value| {
            value
                .get("commit")
                .and_then(|item| item.as_str())
                .map(str::to_owned)
        })
        .or_else(|| {
            commit_dir
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        });
    InspectClient {
        kind: "cursor-server".into(),
        version,
        commit,
        root: commit_dir.display().to_string(),
    }
}

pub(crate) struct BundleScan {
    rpcs: BTreeSet<String>,
    fields: BTreeMap<(String, String), (u32, String)>,
}

fn scan_bundle(path: &Path) -> Result<BundleScan, String> {
    let meta = fs::metadata(path).map_err(|error| error.to_string())?;
    if meta.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "{} exceeds {} byte scan limit",
            path.display(),
            MAX_BUNDLE_BYTES
        ));
    }
    let raw = fs::read_to_string(path).map_err(|error| error.to_string())?;
    Ok(scan_source(&raw))
}

pub(crate) fn scan_source(raw: &str) -> BundleScan {
    let source = preprocess(raw);
    let mut rpcs = extract_rpcs(&source);
    extract_compact_rpcs(&source, &mut rpcs);
    BundleScan {
        rpcs,
        fields: extract_fields(&source),
    }
}

fn preprocess(raw: &str) -> String {
    raw.replace("\\\r\n", "").replace("\\\n", "")
}

fn extract_rpcs(source: &str) -> BTreeSet<String> {
    let mut rpcs = BTreeSet::new();
    let mut search = source;
    while let Some(start) = search.find("typeName") {
        let slice = &search[start..];
        let Some(colon) = slice.find(':') else {
            search = &search[start + 8..];
            continue;
        };
        let after_colon = slice[colon + 1..].trim_start();
        if !after_colon.starts_with('"') {
            search = &search[start + 8..];
            continue;
        }
        let name_body = &after_colon[1..];
        let Some(end) = name_body.find('"') else {
            break;
        };
        let type_name = &name_body[..end];
        let after_name = &name_body[end + 1..];
        if WATCHED_SERVICES.contains(&type_name) {
            if let Some(methods) = find_methods_object(after_name) {
                for method in extract_method_names(methods) {
                    rpcs.insert(format!("{type_name}/{method}"));
                }
            }
        }
        if LEGACY_FALSE_RPCS
            .iter()
            .any(|legacy| legacy.starts_with(&format!("{type_name}/")))
        {
            if let Some(methods) = find_methods_object(after_name) {
                for method in extract_method_names(methods) {
                    rpcs.insert(format!("{type_name}/{method}"));
                }
            }
        }
        search = &name_body[end + 1..];
    }
    rpcs
}

fn find_methods_object(after_type_name: &str) -> Option<&str> {
    let methods_at = after_type_name.find("methods")?;
    let rest = after_type_name[methods_at + "methods".len()..].trim_start();
    if !rest.starts_with(':') {
        return None;
    }
    let rest = rest[1..].trim_start();
    let brace = rest.find('{')?;
    slice_balanced_object(&rest[brace..], METHODS_BLOCK_LIMIT)
}

fn slice_balanced_object(src: &str, max: usize) -> Option<&str> {
    if !src.starts_with('{') {
        return None;
    }
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if index >= max {
            break;
        }
        if in_str {
            if escape {
                escape = false;
                continue;
            }
            if byte == b'\\' {
                escape = true;
                continue;
            }
            if byte == b'"' {
                in_str = false;
            }
            continue;
        }
        match byte {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&src[..=index]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_compact_rpcs(source: &str, rpcs: &mut BTreeSet<String>) {
    for service in WATCHED_SERVICES {
        let needle = format!("\"{service}\":");
        let mut search = source;
        while let Some(start) = search.find(&needle) {
            let rest = search[start + needle.len()..].trim_start();
            if rest.starts_with('{') {
                if let Some(methods) = slice_balanced_object(rest, METHODS_BLOCK_LIMIT) {
                    for method in extract_compact_method_names(methods) {
                        rpcs.insert(format!("{service}/{method}"));
                    }
                }
            }
            search = &search[start + needle.len()..];
        }
    }
}

fn extract_compact_method_names(methods: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut search = methods;
    while let Some(start) = search.find("[\"") {
        let rest = &search[start + 2..];
        if let Some(end) = rest.find('"') {
            let name = &rest[..end];
            if name
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                names.push(name.to_owned());
            }
            search = &rest[end + 1..];
            continue;
        }
        break;
    }
    names
}

fn extract_method_names(methods: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut search = methods;
    while let Some(start) = search.find("name:") {
        let rest = search[start + 5..].trim_start();
        if let Some(stripped) = rest.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                let name = &stripped[..end];
                if name
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_alphabetic())
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                {
                    names.push(name.to_owned());
                }
                search = &stripped[end + 1..];
                continue;
            }
        }
        search = &search[start + 5..];
    }
    names
}

fn extract_fields(source: &str) -> BTreeMap<(String, String), (u32, String)> {
    let mut fields = BTreeMap::new();
    for message in SCHEMA_MESSAGES {
        let needle = format!("return[\"{message}|");
        let mut search = source;
        while let Some(start) = search.find(&needle) {
            let body = &search[start + "return[\"".len()..];
            if let Some(end) = body.find('"') {
                parse_schema_fields(&body[..end], &mut fields);
                search = &body[end + 1..];
            } else {
                break;
            }
        }
    }
    fields
}

fn parse_schema_fields(schema: &str, out: &mut BTreeMap<(String, String), (u32, String)>) {
    let mut parts = schema.split('|');
    let Some(message) = parts.next() else {
        return;
    };
    for part in parts {
        let tokens = part.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 2 {
            continue;
        }
        let Ok(tag) = tokens[0].parse::<u32>() else {
            continue;
        };
        let name = tokens[1].to_owned();
        let type_code = normalize_type(tokens.get(2).copied().unwrap_or(""));
        out.entry((message.to_owned(), name))
            .or_insert((tag, type_code));
    }
}

fn normalize_type(raw: &str) -> String {
    raw.trim_end_matches("message").trim().to_owned()
}

fn daemon_core_complete(
    rpcs: &BTreeSet<String>,
    fields: &BTreeMap<(String, String), (u32, String)>,
) -> bool {
    DAEMON_CORE_RPCS.iter().all(|rpc| rpcs.contains(*rpc))
        && EXPECTED_FIELDS
            .iter()
            .all(|field| fields.contains_key(&(field.message.to_owned(), field.field.to_owned())))
}

fn diff_rpcs(found: &BTreeSet<String>, expected: &[&str]) -> InspectRpcDiff {
    let missing = expected
        .iter()
        .filter(|rpc| !found.contains(**rpc))
        .map(|rpc| (*rpc).to_owned())
        .collect::<Vec<_>>();
    let mut added = LEGACY_FALSE_RPCS
        .iter()
        .filter(|rpc| found.contains(**rpc))
        .map(|rpc| (*rpc).to_owned())
        .collect::<Vec<_>>();
    added.sort();
    let unchanged = expected.len() - missing.len();
    InspectRpcDiff {
        missing,
        added,
        unchanged,
    }
}

fn diff_fields(found: &BTreeMap<(String, String), (u32, String)>) -> InspectFieldDiff {
    let mut changed = Vec::new();
    let mut missing = Vec::new();
    for expected in EXPECTED_FIELDS {
        match found.get(&(expected.message.to_owned(), expected.field.to_owned())) {
            Some((tag, type_code))
                if *tag == expected.tag && type_matches(type_code, expected.type_code) => {}
            Some((tag, type_code)) => changed.push(InspectFieldChange {
                message: expected.message.into(),
                field: expected.field.into(),
                repo_tag: Some(expected.tag),
                client_tag: Some(*tag),
                repo_type: Some(expected.type_code.into()),
                client_type: Some(type_code.clone()),
            }),
            None => missing.push(InspectFieldChange {
                message: expected.message.into(),
                field: expected.field.into(),
                repo_tag: Some(expected.tag),
                client_tag: None,
                repo_type: Some(expected.type_code.into()),
                client_type: None,
            }),
        }
    }
    InspectFieldDiff {
        changed,
        missing,
        added: Vec::new(),
    }
}

fn type_matches(client: &str, expected: &str) -> bool {
    client == expected || client.starts_with(expected) || expected.starts_with(client)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const OK_FIXTURE: &str = r#"
typeName:"agent.v1.AgentService",methods:{runSSE:{name:"RunSSE",I:X},getUsableModels:{
name:"GetUsableModels"}}
typeName:"aiserver.v1.BidiService",methods:{bidiAppend:{name:"BidiAppend",I:BidiAppendRequest}}
typeName:"aiserver.v1.AiService",methods:{availableModels:{name:"AvailableModels"},getUsableModels:{name:"GetUsableModels"}}
typeName:"aiserver.v1.InferenceService",methods:{runInferenceSSE:{name:"RunInferenceSSE",I:BidiRequestId,O:RunInferenceServerMessage}}
$(){return["BidiRequestId|1 request_id 9"]}
$(){return["BidiAppendRequest|1 data 9|2 request_id #0|3 append_seqno 3|4 data_binary 12"]}
$(){return["RunInferenceClientMessage|1 run_request #0 message|4 finish_run #3 message"]}
$(){return["RunInferenceServerMessage|1 heartbeat #0 message|2 run_ready #1 message|100 seq 4"]}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|14 accepts_subagent_model_resolution 8|17 config_fingerprint 12"]}
$(){return["RunInferencePromptModelMetadata|49 subagent_model_config #4?"]}
$(){return["RunInferenceRunRequest|1 conversation_id 9|3 requested_model #0"]}
"#;

    const DRIFT_FIXTURE: &str = r#"
typeName:"agent.v1.AgentService",methods:{runSSE:{name:"RunSSE"}}
typeName:"aiserver.v1.AiService",methods:{availableModels:{name:"AvailableModels"}}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|14 accepts_subagent_model_resolution 8|18 config_fingerprint 12"]}
"#;

    #[test]
    fn extracts_tags_17_and_49_and_rpc_names() {
        let scan = scan_source(OK_FIXTURE);
        assert!(scan.rpcs.contains("agent.v1.AgentService/RunSSE"));
        assert!(scan.rpcs.contains("aiserver.v1.BidiService/BidiAppend"));
        assert!(scan
            .rpcs
            .contains("aiserver.v1.InferenceService/RunInferenceSSE"));
        assert_eq!(
            scan.fields
                .get(&("RunInferenceRunReady".into(), "config_fingerprint".into())),
            Some(&(17, "12".into()))
        );
        assert_eq!(
            scan.fields.get(&(
                "RunInferencePromptModelMetadata".into(),
                "subagent_model_config".into()
            )),
            Some(&(49, "#4?".into()))
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(DAEMON_CORE_RPCS);
        expected.extend_from_slice(AI_CATALOG_RPCS);
        let rpc = diff_rpcs(&scan.rpcs, &expected);
        let fields = diff_fields(&scan.fields);
        assert!(rpc.missing.is_empty());
        assert!(fields.changed.is_empty());
        assert!(fields.missing.is_empty());
    }

    #[test]
    fn strips_backslash_newlines_before_matching() {
        let folded =
            "typeName:\"aiserver.v1.BidiService\",methods:{bidiAppend:{name:\"Bi\\\ndiAppend\"}}";
        let scan = scan_source(folded);
        assert!(scan.rpcs.contains("aiserver.v1.BidiService/BidiAppend"));
    }

    #[test]
    fn inspect_ok_drift_and_missing_fixtures() {
        let ok_root = write_commit_fixture("ok", OK_FIXTURE);
        let ok = inspect_local(Some(ok_root.path()));
        assert_eq!(ok.status, InspectStatus::Ok, "{ok:?}");
        assert_eq!(
            ok.client.as_ref().unwrap().version.as_deref(),
            Some("3.32.4")
        );
        assert!(ok.rpc.missing.is_empty());

        let drift_root = write_commit_fixture("drift", DRIFT_FIXTURE);
        let drift = inspect_local(Some(drift_root.path()));
        assert_eq!(drift.status, InspectStatus::Drift);
        assert!(drift
            .rpc
            .missing
            .contains(&"aiserver.v1.BidiService/BidiAppend".into()));
        assert!(drift
            .fields
            .changed
            .iter()
            .any(|change| change.field == "config_fingerprint" && change.client_tag == Some(18)));

        let missing = tempfile::tempdir().unwrap();
        let unavailable = inspect_local(Some(missing.path()));
        assert_eq!(unavailable.status, InspectStatus::Unavailable);
        assert!(unavailable
            .repair_command
            .as_deref()
            .unwrap_or_default()
            .contains(".cursor-server"));
    }

    const DAEMON_CORE_FIXTURE: &str = r#"
typeName:"agent.v1.AgentService",methods:{runSSE:{name:"RunSSE"}}
typeName:"aiserver.v1.BidiService",methods:{bidiAppend:{name:"BidiAppend"}}
typeName:"aiserver.v1.InferenceService",methods:{runInferenceSSE:{name:"RunInferenceSSE"}}
$(){return["BidiRequestId|1 request_id 9"]}
$(){return["BidiAppendRequest|1 data 9|2 request_id #0|3 append_seqno 3|4 data_binary 12"]}
$(){return["RunInferenceClientMessage|1 run_request #0 message|4 finish_run #3 message"]}
$(){return["RunInferenceServerMessage|2 run_ready #1 message"]}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|14 accepts_subagent_model_resolution 8|17 config_fingerprint 12"]}
$(){return["RunInferencePromptModelMetadata|49 subagent_model_config #4?"]}
$(){return["RunInferenceRunRequest|1 conversation_id 9|3 requested_model #0"]}
"#;

    const COMPACT_CATALOG_FIXTURE: &str = r#"
"agent.v1.AgentService":{runSSE:["RunSSE","server_streaming"],getUsableModels:["GetUsableModels","unary"]}
"aiserver.v1.AiService":{serverTime:["ServerTime","unary"],availableModels:["AvailableModels","unary"],getUsableModels:["GetUsableModels","unary"]}
"#;

    #[test]
    fn daemon_only_does_not_require_available_models() {
        let root = write_named_bundle_fixture(
            "daemon-only",
            "extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin/daemon.cjs",
            DAEMON_CORE_FIXTURE,
        );
        let report = inspect_local(Some(root.path()));
        assert_eq!(report.status, InspectStatus::Ok, "{report:?}");
        assert!(!report
            .rpc
            .missing
            .iter()
            .any(|rpc| rpc.contains("AvailableModels") || rpc.contains("GetUsableModels")));
    }

    #[test]
    fn daemon_only_missing_run_sse_is_drift() {
        let root = write_named_bundle_fixture(
            "daemon-drift",
            "extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin/daemon.cjs",
            r#"
typeName:"aiserver.v1.BidiService",methods:{bidiAppend:{name:"BidiAppend"}}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|14 accepts_subagent_model_resolution 8|17 config_fingerprint 12"]}
"#,
        );
        let report = inspect_local(Some(root.path()));
        assert_eq!(report.status, InspectStatus::Drift);
        assert!(report
            .rpc
            .missing
            .contains(&"agent.v1.AgentService/RunSSE".into()));
    }

    #[test]
    fn extension_host_catalog_markers_are_required_when_present() {
        let root = tempfile::tempdir().unwrap();
        let commit = root.path().join("bin/linux-legacy-x64/0925c4b8roles");
        fs::create_dir_all(commit.join("out/vs/workbench/api/node")).unwrap();
        fs::create_dir_all(
            commit.join("extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin"),
        )
        .unwrap();
        fs::write(
            commit.join("product.json"),
            r#"{"version":"3.32.4","commit":"0925c4b8roles"}"#,
        )
        .unwrap();
        fs::write(
            commit.join("extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin/daemon.cjs"),
            DAEMON_CORE_FIXTURE,
        )
        .unwrap();
        fs::write(
            commit.join("out/vs/workbench/api/node/extensionHostProcess.js"),
            r#""aiserver.v1.AiService":{serverTime:["ServerTime","unary"]}"#,
        )
        .unwrap();
        let report = inspect_local(Some(root.path()));
        assert_eq!(report.status, InspectStatus::Drift, "{report:?}");
        assert!(report
            .rpc
            .missing
            .contains(&"aiserver.v1.AiService/AvailableModels".into()));
    }

    #[test]
    fn extension_host_compact_catalog_is_ok_with_daemon_core() {
        let root = tempfile::tempdir().unwrap();
        let commit = root.path().join("bin/linux-legacy-x64/0925c4b8okrole");
        fs::create_dir_all(commit.join("out/vs/workbench/api/node")).unwrap();
        fs::create_dir_all(
            commit.join("extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin"),
        )
        .unwrap();
        fs::write(
            commit.join("product.json"),
            r#"{"version":"3.32.4","commit":"0925c4b8okrole"}"#,
        )
        .unwrap();
        fs::write(
            commit.join("extensions/cursor-agent-host/dist/agent-host-daemon/dist/bin/daemon.cjs"),
            DAEMON_CORE_FIXTURE,
        )
        .unwrap();
        fs::write(
            commit.join("out/vs/workbench/api/node/extensionHostProcess.js"),
            COMPACT_CATALOG_FIXTURE,
        )
        .unwrap();
        let report = inspect_local(Some(root.path()));
        assert_eq!(report.status, InspectStatus::Ok, "{report:?}");
    }

    #[test]
    fn discovers_newest_cli_and_bin_version_dirs() {
        let root = tempfile::tempdir().unwrap();
        write_version_tree(
            &root.path().join("bin/linux-legacy-x64/oldcommit"),
            "3.30.0",
            DAEMON_CORE_FIXTURE,
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        write_version_tree(
            &root.path().join("cli/newcommit"),
            "3.32.4",
            DAEMON_CORE_FIXTURE,
        );
        let report = inspect_local(Some(root.path()));
        assert_eq!(report.status, InspectStatus::Ok, "{report:?}");
        assert_eq!(
            report.client.as_ref().unwrap().version.as_deref(),
            Some("3.32.4")
        );
        assert!(report
            .client
            .as_ref()
            .unwrap()
            .root
            .contains("cli/newcommit"));
    }

    #[test]
    fn host_cursor_server_bin_reports_ok_when_present() {
        let bin = Path::new("/root/.cursor-server/bin");
        if !bin.is_dir() {
            return;
        }
        let report = inspect_local(Some(bin));
        assert_eq!(
            report.status,
            InspectStatus::Ok,
            "healthy host cursor-server must not be reported as drift: {report:?}"
        );
    }

    fn write_named_bundle_fixture(label: &str, relative: &str, source: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let commit = dir
            .path()
            .join("bin/linux-legacy-x64")
            .join(format!("0925c4b8{label}"));
        let path = commit.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(
            commit.join("product.json"),
            r#"{"version":"3.32.4","commit":"0925c4b8fixture"}"#,
        )
        .unwrap();
        fs::write(path, source).unwrap();
        dir
    }

    fn write_version_tree(commit: &Path, version: &str, source: &str) {
        let bundle = commit.join("extensions/cursor-always-local/dist");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            commit.join("product.json"),
            format!(r#"{{"version":"{version}","commit":"fixture"}}"#),
        )
        .unwrap();
        fs::write(bundle.join("main.js"), source).unwrap();
    }

    fn write_commit_fixture(label: &str, source: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let commit = dir
            .path()
            .join("bin/linux-legacy-x64")
            .join(format!("0925c4b8{label}"));
        let bundle = commit.join("extensions/cursor-always-local/dist");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            commit.join("product.json"),
            r#"{"version":"3.32.4","commit":"0925c4b8fixture"}"#,
        )
        .unwrap();
        let mut file = fs::File::create(bundle.join("main.js")).unwrap();
        file.write_all(source.as_bytes()).unwrap();
        dir
    }
}
