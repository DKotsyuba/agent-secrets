//! Authoritative MCP catalog and dispatch, with only metadata and protected requests.
use crate::{HttpMethod, SecretMode, client, response::Templates};
use agent_mcp_presentation::Renderer;
use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt::Write as _;
// xtask:modules

const NAME_PATTERN: &str = "^[A-Z][A-Z0-9_]{0,63}$";
const LIST_ROWS: usize = 16;
const DESCRIPTION_BYTES: usize = 192;
const HTTP_TEXT_BYTES: usize = 4096;
const HTTP_BODY_BYTES: usize = HTTP_TEXT_BYTES - 256;
const ERROR_TEXT_BYTES: usize = 2048;

/// Export the same discovery definitions the server uses.
pub fn definitions() -> Vec<Value> {
    vec![
        json!({"name":"get_status", "description":"Report the product identity and release qualification. Read-only; works without the vault service.",
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"list_secrets", "description":"List granted secret metadata by name. Lists up to 16 entries per page. Use the last returned name as after to continue. Pages reflect current grants.",
        "inputSchema":{"type":"object","properties":{
            "after":{"type":["string","null"],"pattern":NAME_PATTERN,"description":"Return names strictly after this name. Omit for the first page."}
        },"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"secret_http_request", "description":"Forward an authenticated request to a protected secret's fixed HTTPS URL and method. POST can change upstream state. The result gives the HTTP status and JSON body.",
        "inputSchema":{"type":"object","properties":{
            "name":{"type":"string","pattern":NAME_PATTERN},
            "body":{"description":"JSON request body. Omit or send null for GET."}
        },"required":["name"],"additionalProperties":false},
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true}}),
        // xtask:definitions
    ]
}

/// Register the closed set of product templates.
pub fn templates() -> Vec<(&'static str, &'static str)> {
    vec![
        ("error", include_str!("error.txt.j2")),
        ("list_secrets", include_str!("list_secrets.txt.j2")),
        (
            "secret_http_request",
            include_str!("secret_http_request.txt.j2"),
        ),
        // xtask:templates
    ]
}

/// Return any generated tools still awaiting implementation.
pub fn incomplete() -> Vec<&'static str> {
    let statuses: &[(&str, bool)] = &[
        ("get_status", true),
        ("list_secrets", true),
        ("secret_http_request", true),
        // xtask:readiness
    ];
    statuses
        .iter()
        .filter(|(_, implemented)| !implemented)
        .map(|(name, _)| *name)
        .collect()
}

/// Only named tools in the catalog reach service operations.
pub async fn call(
    name: &str,
    args: Value,
    identity: &Renderer,
    _templates: &Templates,
) -> Option<CallToolResult> {
    match name {
        "get_status" => {
            if !args.as_object().is_some_and(|a| a.is_empty()) {
                return Some(error(_templates, "invalid_arguments", None, false));
            }
            let reply = identity.identity(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
                crate::qualification(),
            );
            Some(text_result(reply.text().to_owned(), reply.is_error()))
        }
        "list_secrets" => Some(list_secrets(args, _templates).await),
        "secret_http_request" => Some(secret_http_request(args, _templates).await),
        // xtask:routes
        _ => None,
    }
}

/// A name bookmark in the live alphabetical list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    after: Option<String>,
}

/// The metadata explicitly selected from the service's list data.
#[derive(Deserialize)]
struct Metadata {
    name: String,
    description: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    project: Option<String>,
    mode: SecretMode,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    method: Option<HttpMethod>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    expires_at: Option<u64>,
}

/// Validated metadata projected for agent use with a bounded display label.
#[derive(Serialize)]
struct SecretRow<'a> {
    name: &'a str,
    description: Option<String>,
    project: Option<&'a str>,
    mode: &'a SecretMode,
    method: Option<&'a HttpMethod>,
    expires_at: Option<u64>,
}

/// Bounded rows and their exact continuation name.
#[derive(Serialize)]
struct ListView<'a> {
    returned: usize,
    rows: Vec<SecretRow<'a>>,
    cursor: Option<&'a str>,
}

/// Create a live page without skipping any of the rows leading to its continuation.
async fn list_secrets(args: Value, templates: &Templates) -> CallToolResult {
    let Ok(args) = serde_json::from_value::<ListArgs>(args) else {
        return error(templates, "invalid_arguments", None, false);
    };
    let after = args.after.as_deref();
    if after.is_some_and(|name| !client::valid_name(name)) {
        return error(templates, "invalid_arguments", None, false);
    }
    let data = match client::call(json!({"op":"list"})).await {
        Ok(data) => data,
        Err(code) => return error(templates, code, after, false),
    };
    let Ok(mut metadata) = serde_json::from_value::<Vec<Metadata>>(data) else {
        return error(templates, "unavailable", after, false);
    };
    metadata.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if metadata.iter().any(|entry| !valid_metadata(entry))
        || metadata.windows(2).any(|pair| pair[0].name == pair[1].name)
    {
        return error(templates, "unavailable", after, false);
    }
    let start = after.map_or(0, |after| {
        metadata.partition_point(|entry| entry.name.as_str() <= after)
    });
    let remaining = &metadata[start..];
    let (page, rest) = remaining.split_at(remaining.len().min(LIST_ROWS));
    let rows = page
        .iter()
        .map(|entry| SecretRow {
            name: &entry.name,
            description: description_label(&entry.description),
            project: entry.project.as_deref(),
            mode: &entry.mode,
            method: entry.method.as_ref(),
            expires_at: entry.expires_at,
        })
        .collect();
    let view = ListView {
        returned: page.len(),
        rows,
        cursor: page
            .last()
            .filter(|_| !rest.is_empty())
            .map(|entry| entry.name.as_str()),
    };
    match templates.render("list_secrets", &view) {
        Ok(text) => text_result(text, false),
        Err(_) => error(templates, "presentation_failed", after, false),
    }
}

/// Verify exact identifiers, metadata limits and the fixed mode/method relation.
fn valid_metadata(entry: &Metadata) -> bool {
    client::valid_name(&entry.name)
        && entry.description.len() <= 512
        && entry.project.as_ref().is_none_or(|project| {
            (1..=64).contains(&project.len())
                && project
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
        && matches!(
            (&entry.mode, &entry.method),
            (SecretMode::Trusted, None) | (SecretMode::Protected, Some(_))
        )
}

/// Quote a descriptive label and visibly omit labels beyond the display budget.
fn description_label(description: &str) -> Option<String> {
    if description.is_empty() {
        return None;
    }
    let label = display_json(&description)?;
    Some(if label.len() <= DESCRIPTION_BYTES {
        label
    } else {
        "[description omitted]".to_owned()
    })
}

/// The agent supplies only the secret name and a dynamic JSON request body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestArgs {
    name: String,
    #[serde(default)]
    body: Value,
}

/// The fixed forward receipt; the JSON body is the requested endpoint content.
#[derive(Deserialize)]
struct HttpReceipt {
    status: u16,
    body: Value,
}

/// HTTP status and a bounded display-safe JSON excerpt.
#[derive(Serialize)]
struct HttpView<'a> {
    name: &'a str,
    status: u16,
    body: Option<&'a str>,
}

/// Forward once and preserve a confirmed HTTP response if its body cannot be displayed.
async fn secret_http_request(args: Value, templates: &Templates) -> CallToolResult {
    let Ok(RequestArgs { name, body }) = serde_json::from_value::<RequestArgs>(args) else {
        return error(templates, "invalid_arguments", None, false);
    };
    if !client::valid_name(&name) {
        return error(templates, "invalid_arguments", None, false);
    }
    let mut req = json!({"op":"request","name":name});
    req["body"] = body;
    let data = match client::call(req).await {
        Ok(data) => data,
        Err(code) => {
            return error(
                templates,
                code,
                Some(&name),
                matches!(code, "unavailable" | "upstream"),
            );
        }
    };
    let Ok(receipt) = serde_json::from_value::<HttpReceipt>(data) else {
        return error(templates, "unavailable", Some(&name), true);
    };
    if !(100..=599).contains(&receipt.status) {
        return error(templates, "unavailable", Some(&name), true);
    }
    let body = display_json(&receipt.body).filter(|body| body.len() <= HTTP_BODY_BYTES);
    let status = receipt.status;
    let view = HttpView {
        name: &name,
        status,
        body: body.as_deref(),
    };
    let text = templates.render_limited("secret_http_request", &view, HTTP_TEXT_BYTES)
        .unwrap_or_else(|_| format!(
            "HTTP_RESPONSE {name} {status}\nPresentation degraded. The HTTP response was received.\n"
        ));
    text_result(text, false)
}

/// Encode a JSON value on one display line, making control and bidi formatting visible.
/// Escaping slashes keeps provider-controlled URLs from becoming automatic links.
fn display_json<T: Serialize>(value: &T) -> Option<String> {
    let encoded = serde_json::to_string(value).ok()?;
    let mut text = String::with_capacity(encoded.len());
    for ch in encoded.chars() {
        match ch {
            '/' => text.push_str("\\/"),
            ch if ch.is_control()
                || matches!(ch,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' |
                    '\u{2066}'..='\u{2069}' | '\u{feff}'
                ) =>
            {
                write!(text, "\\u{:04x}", u32::from(ch)).ok()?
            }
            _ => text.push(ch),
        }
    }
    Some(text)
}

/// A fixed execution error and optional validated identifier.
#[derive(Serialize)]
struct ErrorView<'a> {
    outcome: &'static str,
    code: &'static str,
    name: Option<&'a str>,
    uncertain: bool,
}

/// Report a known local refusal or an HTTP operation that might have reached its endpoint.
fn error(
    templates: &Templates,
    code: &'static str,
    name: Option<&str>,
    uncertain: bool,
) -> CallToolResult {
    let outcome = if uncertain {
        "OUTCOME_UNKNOWN"
    } else {
        "ERROR"
    };
    let view = ErrorView {
        outcome,
        code,
        name,
        uncertain,
    };
    let text = templates
        .render_limited("error", &view, ERROR_TEXT_BYTES)
        .unwrap_or_else(|_| {
            let name = name.unwrap_or("");
            let detail = if uncertain {
                "The endpoint may have received this request.\n"
            } else {
                ""
            };
            format!("{outcome} {code} {name}\nPresentation degraded.\n{detail}")
        });
    text_result(text, true)
}

/// Encode semantic outcome independently of the rendered presentation.
fn text_result(text: String, is_error: bool) -> CallToolResult {
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.is_error = Some(is_error);
    result
}
