//! OpenAPI/Swagger import: turn API descriptions into scan seed requests.
//!
//! Supports OpenAPI 3.x and Swagger 2.0 documents in JSON or YAML. Each
//! operation becomes one concrete [`Request`] targeting the scan origin (the
//! target URL supplies scheme/host/port; the spec supplies the base path and
//! operation path). Path/query/header/cookie parameters and JSON or
//! form-urlencoded request bodies are filled from `example`/`examples`,
//! `default`, `enum`, and schema types, so the normal crawler, passive checks,
//! and insertion-point checks can audit API endpoints with no HTML links.
//!
//! Library entry points:
//!
//! ```no_run
//! # use std::path::Path;
//! let target: url::Url = "http://127.0.0.1:8300/".parse().unwrap();
//! let seeds = vane_api::import_openapi_file(Path::new("openapi.yaml"), &target).unwrap();
//! # let _ = seeds;
//! ```
//!
//! Only local JSON-pointer `$ref`s (`#/components/...`, `#/definitions/...`)
//! are resolved; external refs are rejected with a clear error. Multiple
//! request media types, OAuth flows, and callbacks are not interpreted; the
//! first JSON/form media type is used to build the seed request.
//!
//! Other sources of requests: Postman collections and HAR files
//! ([`import_postman_str`], [`import_har_str`]), SOAP services
//! ([`import_wsdl_str`]), and GraphQL schemas
//! ([`graphql_schema_to_introspection`]).

mod graphql_schema;
mod recorded;
mod soap;

pub use graphql_schema::graphql_schema_to_introspection;
pub use recorded::{import_har_str, import_postman_str};
pub use soap::import_wsdl_str;

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use serde_json::{Map, Value};
use url::Url;
use vane_core::http::Request;

const HTTP_METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_REF_DEPTH: usize = 16;

/// Load an OpenAPI 3.x or Swagger 2.0 file (JSON or YAML) and build one seed
/// [`Request`] per operation, targeted at `target`'s scheme/host/port.
pub fn import_openapi_file(path: &Path, target: &Url) -> Result<Vec<Request>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading OpenAPI spec {}", path.display()))?;
    import_openapi_str(&text, target)
        .with_context(|| format!("parsing OpenAPI spec {}", path.display()))
}

/// Parse an OpenAPI/Swagger document from text (JSON or YAML) and build one
/// seed [`Request`] per operation.
pub fn import_openapi_str(input: &str, target: &Url) -> Result<Vec<Request>> {
    if !matches!(target.scheme(), "http" | "https") {
        bail!(
            "OpenAPI scan target must use http or https (got '{}')",
            target.scheme()
        );
    }
    let doc = parse_document(input)?;
    build_requests(&doc, target)
}

fn parse_document(input: &str) -> Result<Value> {
    let value: Value = match serde_json::from_str(input) {
        Ok(v) => v,
        Err(json_err) => serde_yaml::from_str(input).map_err(|yaml_err| {
            anyhow!("invalid JSON ({json_err}) or YAML ({yaml_err}) OpenAPI document")
        })?,
    };
    if !value.is_object() {
        bail!("OpenAPI document must be a JSON/YAML object");
    }
    Ok(value)
}

fn build_requests(doc: &Value, target: &Url) -> Result<Vec<Request>> {
    let is_v3 = match doc.get("openapi").and_then(Value::as_str) {
        Some(version) if version.starts_with("3.") => true,
        Some(version) => bail!("unsupported OpenAPI version '{version}' (expected 3.x)"),
        None => match doc.get("swagger").and_then(Value::as_str) {
            Some(version) if version.starts_with("2.") => false,
            Some(version) => bail!("unsupported Swagger version '{version}' (expected 2.0)"),
            None => bail!("missing `openapi` (3.x) or `swagger` (2.0) version field"),
        },
    };
    let default_prefix = if is_v3 {
        doc.get("servers")
            .and_then(Value::as_array)
            .and_then(|servers| servers.first())
            .map(server_prefix)
            .transpose()?
            .unwrap_or_default()
    } else {
        swagger_base_path(doc)?
    };
    let origin = target.origin().ascii_serialization();
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("OpenAPI document is missing a `paths` object"))?;

    // Published descriptions are often sloppy. One bad entry must not hide the
    // rest of the API, so it is skipped and reported.
    let mut requests = Vec::new();
    let mut problems: Vec<anyhow::Error> = Vec::new();
    for (path, raw_item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        let item = PathItem {
            doc,
            origin: &origin,
            is_v3,
            default_prefix: &default_prefix,
            path,
        };
        if let Err(problem) = item.build(raw_item, target, &mut requests, &mut problems) {
            problems.push(problem);
        }
    }
    if requests.is_empty() {
        return Err(problems
            .into_iter()
            .next()
            .unwrap_or_else(|| anyhow!("OpenAPI document contains no accepted operations")));
    }
    for problem in &problems {
        tracing::warn!("skipped part of the OpenAPI document: {problem:#}");
    }
    Ok(requests)
}

struct PathItem<'a> {
    doc: &'a Value,
    origin: &'a str,
    is_v3: bool,
    default_prefix: &'a str,
    path: &'a str,
}

impl PathItem<'_> {
    /// Add a request per operation. An `Err` concerns the whole path; problems
    /// with single operations go to `problems`.
    fn build(
        &self,
        raw_item: &Value,
        target: &Url,
        requests: &mut Vec<Request>,
        problems: &mut Vec<anyhow::Error>,
    ) -> Result<()> {
        let (doc, path) = (self.doc, self.path);
        if !path.starts_with('/') {
            bail!("OpenAPI path '{path}' must start with '/'");
        }
        let path_item = resolve(doc, raw_item)?;
        let path_item_obj = path_item
            .as_object()
            .ok_or_else(|| anyhow!("path item '{path}' must be an object"))?;
        let path_params = path_item_obj
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let path_prefix = path_item_obj
            .get("servers")
            .and_then(Value::as_array)
            .and_then(|servers| servers.first())
            .map(server_prefix)
            .transpose()?;

        for method in HTTP_METHODS {
            let Some(raw_op) = path_item_obj.get(*method) else {
                continue;
            };
            let built = (|| {
                let op = resolve(doc, raw_op)?;
                let op_obj = op
                    .as_object()
                    .ok_or_else(|| anyhow!("operation {method} {path} must be an object"))?;
                let op_prefix = op_obj
                    .get("servers")
                    .and_then(Value::as_array)
                    .and_then(|servers| servers.first())
                    .map(server_prefix)
                    .transpose()?;
                let prefix = op_prefix
                    .or(path_prefix.clone())
                    .unwrap_or_else(|| self.default_prefix.to_string());
                build_operation_request(
                    doc,
                    target,
                    self.origin,
                    self.is_v3,
                    prefix.as_str(),
                    method.to_ascii_uppercase(),
                    path,
                    &path_params,
                    op_obj,
                )
            })();
            match built {
                Ok(request) => requests.push(request),
                Err(problem) => problems.push(problem),
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_operation_request(
    doc: &Value,
    _target: &Url,
    origin: &str,
    is_v3: bool,
    prefix: &str,
    method: String,
    path: &str,
    path_params: &[Value],
    op: &Map<String, Value>,
) -> Result<Request> {
    let op_params = op
        .get("parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // Path-level parameters followed by operation-level parameters; operation
    // entries override same-name/location entries.
    let mut params: Vec<(String, String, Map<String, Value>)> = Vec::new();
    for raw in path_params.iter().chain(op_params.iter()) {
        let resolved = resolve(doc, raw)?;
        let obj = resolved
            .as_object()
            .ok_or_else(|| anyhow!("parameter in {method} {path} must be an object"))?
            .clone();
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("parameter in {method} {path} is missing `name`"))?
            .to_string();
        let location = obj
            .get("in")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("parameter '{name}' in {method} {path} is missing `in`"))?
            .to_string();
        if let Some(existing) = params
            .iter_mut()
            .find(|(n, loc, _)| *n == name && *loc == location)
        {
            existing.2 = obj;
        } else {
            params.push((name, location, obj));
        }
    }

    let mut path_values: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut cookies: Vec<(String, String)> = Vec::new();

    for (name, location, param) in &params {
        match location.as_str() {
            "path" => {
                let value = parameter_value(doc, param)?;
                path_values.insert(name.clone(), value);
            }
            "query" => {
                for value in parameter_values(doc, param)? {
                    query_pairs.push((name.clone(), value));
                }
            }
            "header" => {
                if is_transport_header(name) {
                    continue;
                }
                let value = parameter_value(doc, param)?;
                set_header(
                    &mut headers,
                    name,
                    &sanitize_header_value(&value, method.as_str(), path)?,
                );
            }
            "cookie" => {
                let value = parameter_value(doc, param)?;
                cookies.push((name.clone(), value));
            }
            "body" | "formData" => {}
            other => bail!("operation {method} {path}: unsupported parameter location '{other}'"),
        }
    }

    let full_path =
        substitute_path_params(&join_paths(prefix, path)?, &path_values, &method, path)?;
    let mut url_str = format!("{origin}{full_path}");
    if !query_pairs.is_empty() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in &query_pairs {
            serializer.append_pair(name, value);
        }
        url_str.push('?');
        url_str.push_str(&serializer.finish());
    }
    let url = Url::parse(&url_str)
        .with_context(|| format!("building URL for {method} {path}: {url_str}"))?;
    let target_line = origin_form(&url);

    let (body, body_content_type) = if is_v3 {
        build_v3_body(doc, op, &method, path)?
    } else {
        build_v2_body(doc, op, &params, &method, path)?
    };

    if !cookies.is_empty() {
        let joined = cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        set_header(
            &mut headers,
            "Cookie",
            &sanitize_header_value(&joined, &method, path)?,
        );
    }
    if let Some(content_type) = body_content_type {
        set_header(
            &mut headers,
            "Content-Type",
            &sanitize_header_value(&content_type, &method, path)?,
        );
    }
    if let Some(bytes) = &body {
        set_header(&mut headers, "Content-Length", &bytes.len().to_string());
    } else {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-length"));
    }

    let authority = host_header(&url);
    let mut raw =
        format!("{method} {target_line} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (name, value) in &headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    raw.push_str("\r\n");
    let mut raw_bytes = raw.into_bytes();
    if let Some(bytes) = body {
        raw_bytes.extend_from_slice(&bytes);
    }
    Ok(Request::from_raw(url, Bytes::from(raw_bytes)))
}

fn parameter_values(doc: &Value, param: &Map<String, Value>) -> Result<Vec<String>> {
    let value = parameter_sample(doc, param)?;
    Ok(match value {
        Value::Array(items) => items.iter().map(value_to_param_string).collect(),
        other => vec![value_to_param_string(&other)],
    })
}

fn parameter_value(doc: &Value, param: &Map<String, Value>) -> Result<String> {
    let values = parameter_values(doc, param)?;
    Ok(values.into_iter().next().unwrap_or_default())
}

fn parameter_sample(doc: &Value, param: &Map<String, Value>) -> Result<Value> {
    if let Some(example) = param.get("example") {
        return Ok(example.clone());
    }
    if let Some(example) = first_example(param.get("examples")) {
        return Ok(example);
    }
    if let Some(example) = param.get("x-example") {
        return Ok(example.clone());
    }
    if let Some(schema) = param.get("schema") {
        sample_schema(doc, schema, 0)
    } else {
        // Swagger 2 non-body parameters carry type/format/items/enum/default
        // directly on the parameter object.
        sample_schema(doc, &Value::Object(param.clone()), 0)
    }
}

fn first_example(examples: Option<&Value>) -> Option<Value> {
    let map = examples?.as_object()?;
    let (_, first) = map.iter().next()?;
    if let Some(obj) = first.as_object() {
        obj.get("value").cloned()
    } else {
        Some(first.clone())
    }
}

fn sample_schema(doc: &Value, node: &Value, depth: usize) -> Result<Value> {
    if depth >= MAX_SCHEMA_DEPTH {
        return Ok(Value::String("sample".into()));
    }
    let resolved = resolve(doc, node)?;
    let obj = match resolved.as_object() {
        Some(obj) => obj,
        None => return Ok(Value::String("sample".into())),
    };
    if let Some(example) = obj.get("example") {
        return Ok(example.clone());
    }
    if let Some(example) = first_example(obj.get("examples")) {
        return Ok(example);
    }
    if let Some(default) = obj.get("default") {
        return Ok(default.clone());
    }
    if let Some(first) = obj
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
    {
        return Ok(first.clone());
    }

    // allOf: merge object properties from every branch plus direct properties.
    if let Some(branches) = obj.get("allOf").and_then(Value::as_array) {
        let mut merged_props = Map::new();
        let mut saw_object = false;
        for branch in branches {
            let resolved_branch = resolve(doc, branch)?;
            let Some(branch_obj) = resolved_branch.as_object() else {
                continue;
            };
            if let Some(props) = branch_obj.get("properties").and_then(Value::as_object) {
                saw_object = true;
                for (name, schema) in props {
                    merged_props.insert(name.clone(), schema.clone());
                }
            } else if branch_obj
                .get("type")
                .and_then(Value::as_str)
                .is_none_or(|t| t == "object")
            {
                saw_object = true;
            }
            if let Some(example) = branch_obj.get("example") {
                if merged_props.is_empty() && !saw_object {
                    return Ok(example.clone());
                }
            }
        }
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            saw_object = true;
            for (name, schema) in props {
                merged_props.insert(name.clone(), schema.clone());
            }
        }
        if saw_object || !merged_props.is_empty() {
            let mut out = Map::new();
            for (name, schema) in merged_props {
                out.insert(name, sample_schema(doc, &schema, depth + 1)?);
            }
            return Ok(Value::Object(out));
        }
        if let Some(first) = branches.first() {
            return sample_schema(doc, first, depth + 1);
        }
    }

    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        let mut out = Map::new();
        for (name, schema) in props {
            out.insert(name.clone(), sample_schema(doc, schema, depth + 1)?);
        }
        return Ok(Value::Object(out));
    }

    for key in ["oneOf", "anyOf"] {
        if let Some(first) = obj
            .get(key)
            .and_then(Value::as_array)
            .and_then(|branches| branches.first())
        {
            return sample_schema(doc, first, depth + 1);
        }
    }

    let schema_type = schema_type(obj);
    match schema_type.as_deref() {
        Some("object") => {
            if let Some(additional) = obj.get("additionalProperties") {
                if additional.is_object() {
                    return Ok(Value::Object(Map::from_iter([(
                        "key".to_string(),
                        sample_schema(doc, additional, depth + 1)?,
                    )])));
                }
            }
            Ok(Value::Object(Map::new()))
        }
        Some("array") => {
            let item = obj
                .get("items")
                .map(|items| sample_schema(doc, items, depth + 1))
                .transpose()?
                .unwrap_or_else(|| Value::String("sample".into()));
            Ok(Value::Array(vec![item]))
        }
        Some("integer") | Some("number") => Ok(Value::from(1)),
        Some("boolean") => Ok(Value::Bool(true)),
        Some("string") => Ok(Value::String(sample_string(
            obj.get("format").and_then(Value::as_str),
        ))),
        Some("null") | None => Ok(Value::String("sample".into())),
        Some(other) => Ok(Value::String(format!("sample-{other}"))),
    }
}

fn schema_type(obj: &Map<String, Value>) -> Option<String> {
    match obj.get("type")? {
        Value::String(s) => Some(s.clone()),
        Value::Array(types) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .map(str::to_string),
        _ => None,
    }
}

fn sample_string(format: Option<&str>) -> String {
    match format.unwrap_or("").to_ascii_lowercase().as_str() {
        "uuid" => "00000000-0000-4000-8000-000000000000".into(),
        "date" => "2024-01-01".into(),
        "date-time" => "2024-01-01T00:00:00Z".into(),
        "time" => "00:00:00Z".into(),
        "email" => "user@example.test".into(),
        "uri" | "url" => "https://example.test/".into(),
        "hostname" => "example.test".into(),
        "ipv4" => "192.0.2.1".into(),
        "ipv6" => "2001:db8::1".into(),
        "byte" => "c2FtcGxl".into(),
        "binary" => "sample".into(),
        _ => "sample".into(),
    }
}

fn build_v3_body(
    doc: &Value,
    op: &Map<String, Value>,
    method: &str,
    path: &str,
) -> Result<(Option<Vec<u8>>, Option<String>)> {
    let Some(raw_body) = op.get("requestBody") else {
        return Ok((None, None));
    };
    let resolved = resolve(doc, raw_body)?;
    let body_obj = resolved
        .as_object()
        .ok_or_else(|| anyhow!("requestBody in {method} {path} must be an object"))?;
    let Some(content) = body_obj.get("content").and_then(Value::as_object) else {
        return Ok((None, None));
    };
    if content.is_empty() {
        return Ok((None, None));
    }
    let media_keys: Vec<&String> = content.keys().collect();
    let media_key = media_keys
        .iter()
        .find(|k| k.to_ascii_lowercase().contains("json"))
        .or_else(|| {
            media_keys
                .iter()
                .find(|k| k.to_ascii_lowercase().contains("x-www-form-urlencoded"))
        })
        .copied()
        .unwrap_or(media_keys[0]);
    let media = content
        .get(media_key)
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("requestBody media type '{media_key}' must be an object"))?;
    let value = if let Some(example) = media.get("example") {
        Some(example.clone())
    } else if let Some(example) = first_example(media.get("examples")) {
        Some(example)
    } else if let Some(schema) = media.get("schema") {
        Some(sample_schema(doc, schema, 0)?)
    } else {
        None
    };
    serialize_body(media_key, value, method, path)
}

fn build_v2_body(
    doc: &Value,
    op: &Map<String, Value>,
    params: &[(String, String, Map<String, Value>)],
    method: &str,
    path: &str,
) -> Result<(Option<Vec<u8>>, Option<String>)> {
    let consumes = op
        .get("consumes")
        .and_then(Value::as_array)
        .or_else(|| doc.get("consumes").and_then(Value::as_array));
    let first_consume = consumes
        .and_then(|list| list.first())
        .and_then(Value::as_str)
        .unwrap_or("application/json");

    let form_fields: Vec<&Map<String, Value>> = params
        .iter()
        .filter(|(_, location, _)| location == "formData")
        .map(|(_, _, obj)| obj)
        .collect();
    if !form_fields.is_empty() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for field in form_fields {
            let name = field.get("name").and_then(Value::as_str).unwrap_or("");
            let value = parameter_sample(doc, field)?;
            let text = value_to_param_string(&value);
            serializer.append_pair(name, &text);
        }
        return Ok((
            Some(serializer.finish().into_bytes()),
            Some("application/x-www-form-urlencoded".into()),
        ));
    }

    let Some(body_param) = params
        .iter()
        .find(|(_, location, _)| location == "body")
        .map(|(_, _, obj)| obj)
    else {
        return Ok((None, None));
    };
    let value = if let Some(example) = body_param.get("example") {
        Some(example.clone())
    } else if let Some(example) = first_example(body_param.get("examples")) {
        Some(example)
    } else if let Some(schema) = body_param.get("schema") {
        Some(sample_schema(doc, schema, 0)?)
    } else {
        None
    };
    serialize_body(first_consume, value, method, path)
}

fn serialize_body(
    media_type: &str,
    value: Option<Value>,
    method: &str,
    path: &str,
) -> Result<(Option<Vec<u8>>, Option<String>)> {
    let lower = media_type.to_ascii_lowercase();
    if lower.contains("json") {
        let value = value.unwrap_or_else(|| Value::Object(Map::new()));
        let body = serde_json::to_string(&value)
            .with_context(|| format!("serializing JSON body for {method} {path}"))?;
        return Ok((Some(body.into_bytes()), Some(media_type.to_string())));
    }
    if lower.contains("x-www-form-urlencoded") {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        if let Some(Value::Object(map)) = value {
            for (key, value) in map {
                serializer.append_pair(&key, &value_to_param_string(&value));
            }
        }
        return Ok((
            Some(serializer.finish().into_bytes()),
            Some(media_type.to_string()),
        ));
    }
    // Unsupported media types (multipart, XML, binary, ...): keep the seed
    // request reachable with query/header/path parameters, but omit the body.
    Ok((None, None))
}

fn value_to_param_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn join_paths(prefix: &str, path: &str) -> Result<String> {
    let mut path = path.to_string();
    if path.is_empty() || !path.starts_with('/') {
        bail!("OpenAPI operation path '{path}' must start with '/'");
    }
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() || prefix == "/" {
        return Ok(path);
    }
    if !prefix.starts_with('/') {
        bail!("OpenAPI base path '{prefix}' must start with '/'");
    }
    if path == "/" {
        path = String::new();
    }
    Ok(format!("{prefix}{path}"))
}

fn substitute_path_params(
    path: &str,
    values: &std::collections::BTreeMap<String, String>,
    method: &str,
    template: &str,
) -> Result<String> {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            bail!("operation {method} {template}: unterminated path template brace");
        };
        let name = &after[..close];
        // An undeclared parameter is still a parameter.
        let lower = name.to_ascii_lowercase();
        let value = match values.get(name) {
            Some(value) => value.as_str(),
            None if lower.contains("mail") => "vane@example.com",
            None if lower.ends_with("id") => "1",
            None => "vane",
        };
        out.push_str(&percent_encode_path_segment(value));
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn percent_encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn swagger_base_path(doc: &Value) -> Result<String> {
    let Some(raw) = doc.get("basePath").and_then(Value::as_str) else {
        return Ok(String::new());
    };
    let path = raw.trim_end_matches('/').to_string();
    if path.is_empty() || path == "/" {
        Ok(String::new())
    } else if path.starts_with('/') {
        Ok(path)
    } else {
        bail!("Swagger basePath '{raw}' must start with '/'");
    }
}

fn server_prefix(server: &Value) -> Result<String> {
    let obj = server
        .as_object()
        .ok_or_else(|| anyhow!("server entry must be an object"))?;
    let raw_url = obj
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("server entry is missing `url`"))?;
    let mut expanded = raw_url.to_string();
    if let Some(variables) = obj.get("variables").and_then(Value::as_object) {
        for (name, variable) in variables {
            let default = variable
                .get("default")
                .ok_or_else(|| anyhow!("server variable '{{{name}}}' has no `default`"))?;
            let text = match default {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            expanded = expanded.replace(&format!("{{{name}}}"), &text);
        }
    }
    if expanded.contains('{') {
        bail!("server URL '{raw_url}' has unresolved variable placeholders");
    }
    let path = match Url::parse(&expanded) {
        Ok(parsed) => parsed.path().to_string(),
        Err(_) => expanded,
    };
    let path = path.trim_end_matches('/').to_string();
    if path.is_empty() || path == "/" {
        Ok(String::new())
    } else if path.starts_with('/') {
        Ok(path)
    } else {
        Ok(format!("/{path}"))
    }
}

fn resolve<'a>(doc: &'a Value, node: &'a Value) -> Result<&'a Value> {
    resolve_depth(doc, node, 0)
}

fn resolve_depth<'a>(doc: &'a Value, node: &'a Value, depth: usize) -> Result<&'a Value> {
    if depth > MAX_REF_DEPTH {
        bail!("$ref chain is too deep or cyclic");
    }
    let Some(obj) = node.as_object() else {
        return Ok(node);
    };
    let Some(reference) = obj.get("$ref").and_then(Value::as_str) else {
        return Ok(node);
    };
    let Some(pointer) = reference.strip_prefix("#/") else {
        bail!("external $ref '{reference}' is not supported (only local #/... refs)");
    };
    let target =
        pointer_get(doc, pointer).ok_or_else(|| anyhow!("unresolved local $ref '{reference}'"))?;
    resolve_depth(doc, target, depth + 1)
}

fn pointer_get<'a>(doc: &'a Value, pointer: &str) -> Option<&'a Value> {
    let mut current = doc;
    for raw in pointer.split('/') {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map.get(&segment)?,
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

/// A request with these headers and body, and correct framing.
fn plain_request<'a>(
    method: &str,
    url: &Url,
    headers: impl IntoIterator<Item = &'a (String, String)>,
    body: &[u8],
) -> Request {
    let clean = |text: &str| text.replace(['\r', '\n', '\0'], " ");
    let mut raw = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method.replace(|c: char| !c.is_ascii_alphabetic(), ""),
        origin_form(url),
        host_header(url)
    );
    for (name, value) in headers {
        raw.push_str(&format!("{}: {}\r\n", clean(name).trim(), clean(value)));
    }
    if !body.is_empty() || !matches!(method, "GET" | "HEAD") {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(body);
    Request::from_raw(url.clone(), Bytes::from(raw))
}

fn is_transport_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "content-length" | "connection" | "transfer-encoding" | "content-type"
    )
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(existing) = headers
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        existing.1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn sanitize_header_value(value: &str, method: &str, path: &str) -> Result<String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        bail!("operation {method} {path}: header value contains CR, LF, or NUL");
    }
    Ok(value.to_string())
}

fn host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) if !is_default_port(url.scheme(), port) => format!("{host}:{port}"),
        _ => host.to_string(),
    }
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    matches!((scheme, port), ("http", 80) | ("https", 443))
}

fn origin_form(url: &Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Url {
        "http://127.0.0.1:8300/".parse().unwrap()
    }

    fn raw(req: &Request) -> String {
        String::from_utf8_lossy(req.raw()).to_string()
    }

    #[test]
    fn openapi3_generates_seed_requests_for_all_parts() {
        let spec = r#"
openapi: 3.0.3
info: {title: demo, version: "1"}
servers:
  - url: "https://api.example.test/api/{ver}"
    variables:
      ver: {default: v1}
paths:
  /users/{id}:
    parameters:
      - name: id
        in: path
        required: true
        schema: {type: integer}
    get:
      parameters:
        - name: search
          in: query
          schema: {type: string, example: "ada"}
        - name: tags
          in: query
          schema: {type: array, items: {type: string, enum: [admin]}}
        - name: X-Trace
          in: header
          schema: {type: string, default: trace-1}
        - name: sid
          in: cookie
          schema: {type: string, default: abc}
      responses: {"200": {description: ok}}
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UserInput'
      responses: {"200": {description: ok}}
components:
  schemas:
    UserInput:
      type: object
      properties:
        name: {type: string, example: "Ada"}
        age: {type: integer}
        tags: {type: array, items: {type: string}}
      required: [name]
"#;
        let seeds = import_openapi_str(spec, &target()).unwrap();
        assert_eq!(seeds.len(), 2);

        let get = raw(&seeds[0]);
        assert!(
            get.starts_with("GET /api/v1/users/1?search=ada&tags=admin HTTP/1.1\r\n"),
            "{get}"
        );
        assert!(get.to_ascii_lowercase().contains("x-trace: trace-1"));
        assert!(get.to_ascii_lowercase().contains("cookie: sid=abc"));
        assert!(!get.to_ascii_lowercase().contains("content-length"));

        let post = raw(&seeds[1]);
        assert!(
            post.starts_with("POST /api/v1/users/1 HTTP/1.1\r\n"),
            "{post}"
        );
        assert!(post
            .to_ascii_lowercase()
            .contains("content-type: application/json"));
        let (head, body) = post.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["name"], "Ada");
        assert_eq!(parsed["age"], 1);
        assert_eq!(parsed["tags"], serde_json::json!(["sample"]));
        let body_len = body.len().to_string();
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {body_len}")),
            "{post}"
        );
    }

    #[test]
    fn swagger2_json_body_refs_and_form_data_work() {
        let spec = r##"{
  "swagger": "2.0",
  "basePath": "/api",
  "paths": {
    "/pets/{id}": {
      "post": {
        "parameters": [
          {"name": "id", "in": "path", "required": true, "type": "integer", "default": 7},
          {"name": "pet", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}
        ],
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/login": {
      "post": {
        "consumes": ["application/x-www-form-urlencoded"],
        "parameters": [
          {"name": "username", "in": "formData", "type": "string", "default": "ada"},
          {"name": "remember", "in": "formData", "type": "boolean", "default": true}
        ],
        "responses": {"200": {"description": "ok"}}
      }
    }
  },
  "definitions": {
    "Pet": {
      "allOf": [
        {"type": "object", "properties": {"name": {"type": "string", "enum": ["Rex"]}}},
        {"type": "object", "properties": {"age": {"type": "integer"}}}
      ]
    }
  }
}"##;
        let seeds = import_openapi_str(spec, &target()).unwrap();
        assert_eq!(seeds.len(), 2);
        let pet = seeds
            .iter()
            .map(raw)
            .find(|r| r.starts_with("POST /api/pets/7 HTTP/1.1\r\n"))
            .unwrap();
        let (_, body) = pet.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed, serde_json::json!({"age": 1, "name": "Rex"}));

        let login = seeds
            .iter()
            .map(raw)
            .find(|r| r.starts_with("POST /api/login HTTP/1.1\r\n"))
            .unwrap();
        assert!(login
            .to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded"));
        assert!(login.ends_with("username=ada&remember=true"), "{login}");
    }

    #[test]
    fn errors_are_clear_for_bad_documents_and_refs() {
        let err = import_openapi_str("not: [valid", &target()).unwrap_err();
        assert!(err.to_string().contains("invalid JSON"), "{err}");

        let missing_version = import_openapi_str("{}", &target()).unwrap_err();
        assert!(
            missing_version.to_string().contains("missing `openapi`"),
            "{missing_version}"
        );

        let external_ref = r#"
openapi: 3.0.0
paths:
  /x:
    get:
      parameters:
        - $ref: './other.yaml#/components/parameters/X'
      responses: {"200": {description: ok}}
"#;
        let err = import_openapi_str(external_ref, &target()).unwrap_err();
        assert!(err.to_string().contains("external $ref"), "{err}");

        let unresolved = r#"
openapi: 3.0.0
paths:
  /x:
    get:
      parameters:
        - $ref: '#/components/parameters/Missing'
      responses: {"200": {description: ok}}
"#;
        let err = import_openapi_str(unresolved, &target()).unwrap_err();
        assert!(err.to_string().contains("unresolved local $ref"), "{err}");

        let no_paths = "openapi: 3.0.0\npaths: {}\n";
        let err = import_openapi_str(no_paths, &target()).unwrap_err();
        assert!(err.to_string().contains("no accepted operations"), "{err}");
    }

    #[test]
    fn sloppy_entries_do_not_hide_the_rest() {
        let spec = r##"{"openapi":"3.0.0","paths":{
            "/a/{email}/{userId}":{"get":{"responses":{}}},
            "/b":{"get":{"parameters":[{"$ref":"#/nowhere"}],"responses":{}},"post":{"responses":{}}},
            "no-slash":{"get":{"responses":{}}}}}"##;
        let mut got: Vec<String> = import_openapi_str(spec, &target())
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", r.parsed().method, r.url.path()))
            .collect();
        got.sort();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].starts_with("GET /a/vane") && got[0].ends_with("/1"),
            "{got:?}"
        );
        assert_eq!(got[1], "POST /b");
    }
}
