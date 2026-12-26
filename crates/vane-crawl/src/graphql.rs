//! GraphQL operations from the server's own schema.
//!
//! A GraphQL service has one address and no links: which operations exist and
//! what they accept is only known from its schema. When the server answers an
//! introspection query, every query and mutation becomes a request with
//! sample arguments, so the arguments are audited like any other parameter.

use crate::links::smart_value;
use bytes::Bytes;
use serde_json::Value;
use std::collections::HashMap;
use vane_core::http::Request;

/// Where GraphQL services usually listen.
pub const USUAL_PATHS: &[&str] = &["/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1"];

/// Operations taken from one schema.
const MAX_OPERATIONS: usize = 200;

const INTROSPECTION: &str =
    "query { __schema { queryType { name } mutationType { name } types { kind name \
fields { name args { name type { ...T } } type { ...T } } \
inputFields { name type { ...T } } enumValues { name } } } } \
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }";

/// Whether the address looks like a GraphQL service (not a script about one).
pub fn is_endpoint(url: &url::Url) -> bool {
    let last = url.path().trim_end_matches('/').rsplit('/').next();
    last.is_some_and(|name| {
        let name = name.to_ascii_lowercase();
        name == "gql" || (name.contains("graphql") && !name.contains('.'))
    })
}

/// A request carrying `query`.
fn request(url: &url::Url, query: &str) -> Request {
    let body = serde_json::json!({ "query": query }).to_string();
    let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let raw = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    Request::from_raw(url.clone(), Bytes::from(raw))
}

pub fn introspection(url: &url::Url) -> Request {
    request(url, INTROSPECTION)
}

/// The GraphQL document a request carries. Every operation is sent to the
/// same address, so this is what tells two of them apart.
pub fn document(request: &Request) -> Option<String> {
    let parsed = request.parsed();
    let body = request.raw().get(parsed.body.clone())?;
    if !body.starts_with(b"{\"query\":") {
        return None;
    }
    let body: Value = serde_json::from_slice(body).ok()?;
    Some(body.get("query")?.as_str()?.to_string())
}

/// Whether the request is a GraphQL query, which only reads.
pub fn is_query(request: &Request) -> bool {
    document(request).is_some_and(|text| {
        let text = text.trim_start();
        text.starts_with('{') || text.starts_with("query")
    })
}

/// One request per operation in the introspection answer `body`, except those
/// whose name `allows` rejects (queries too: nothing stops one from deleting)
/// and those that take no arguments, which offer nothing to test and tend to
/// be the ones that start something (`systemUpdate`).
pub fn operations(url: &url::Url, body: &[u8], allows: impl Fn(&str) -> bool) -> Vec<Request> {
    let Ok(answer) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let schema = &answer["data"]["__schema"];
    let types: HashMap<&str, &Value> = list(&schema["types"])
        .iter()
        .filter_map(|t| Some((t["name"].as_str()?, t)))
        .collect();
    let mut out = Vec::new();
    for (root, keyword) in [("queryType", "query"), ("mutationType", "mutation")] {
        let Some(root) = schema[root]["name"].as_str().and_then(|n| types.get(n)) else {
            continue;
        };
        for field in list(&root["fields"]) {
            let Some(name) = field["name"].as_str() else {
                continue;
            };
            if !allows(name) {
                continue;
            }
            let call = call(field, &types);
            let selection = selection(&field["type"], &types, 0);
            if !call.contains('(') {
                continue;
            }
            out.push(request(url, &format!("{keyword} {{ {call}{selection} }}")));
            if out.len() == MAX_OPERATIONS {
                return out;
            }
        }
    }
    out
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// `name(argument: value, …)`.
fn call(field: &Value, types: &HashMap<&str, &Value>) -> String {
    let name = field["name"].as_str().unwrap_or_default();
    let arguments: Vec<String> = list(&field["args"])
        .iter()
        .filter_map(|arg| {
            let arg_name = arg["name"].as_str()?;
            Some(format!(
                "{arg_name}: {}",
                literal(&arg["type"], arg_name, types, 0)?
            ))
        })
        .collect();
    if arguments.is_empty() {
        name.to_string()
    } else {
        format!("{name}({})", arguments.join(", "))
    }
}

/// A sample value of type `ty` for the argument or input field `name`.
fn literal(ty: &Value, name: &str, types: &HashMap<&str, &Value>, depth: usize) -> Option<String> {
    let type_name = ty["name"].as_str().unwrap_or_default();
    match ty["kind"].as_str()? {
        "NON_NULL" => literal(&ty["ofType"], name, types, depth),
        "LIST" => Some(format!("[{}]", literal(&ty["ofType"], name, types, depth)?)),
        "ENUM" => {
            let value = list(&types.get(type_name)?["enumValues"]).first()?;
            value["name"].as_str().map(str::to_string)
        }
        "INPUT_OBJECT" if depth < 3 => {
            let fields: Vec<String> = list(&types.get(type_name)?["inputFields"])
                .iter()
                .filter_map(|f| {
                    let field = f["name"].as_str()?;
                    let value = literal(&f["type"], field, types, depth + 1)?;
                    Some(format!("{field}: {value}"))
                })
                .collect();
            Some(format!("{{{}}}", fields.join(", ")))
        }
        "SCALAR" => Some(match type_name {
            "Int" => "1".into(),
            "Float" => "1.5".into(),
            // Asking for the public view of things rarely needs privileges.
            "Boolean" => "true".into(),
            "ID" => "\"1\"".into(),
            _ => Value::from(smart_value("text", name)).to_string(),
        }),
        _ => None,
    }
}

/// ` { field … }` for object types: their plain fields and, one level down,
/// those of the objects they contain. Empty for scalars.
fn selection(ty: &Value, types: &HashMap<&str, &Value>, depth: usize) -> String {
    let mut ty = ty;
    while matches!(ty["kind"].as_str(), Some("NON_NULL" | "LIST")) {
        ty = &ty["ofType"];
    }
    match ty["kind"].as_str() {
        // Types refer to each other in circles, so the depth is fixed.
        Some("OBJECT" | "INTERFACE") if depth < 2 => {}
        Some("OBJECT" | "INTERFACE" | "UNION") => return " { __typename }".into(),
        _ => return String::new(),
    }
    let mut fields = vec!["__typename".to_string()];
    let known = ty["name"].as_str().and_then(|n| types.get(n));
    for field in known.map(|t| list(&t["fields"])).unwrap_or_default() {
        let Some(name) = field["name"].as_str() else {
            continue;
        };
        let required = |arg: &Value| arg["type"]["kind"].as_str() == Some("NON_NULL");
        if list(&field["args"]).iter().any(required) {
            continue;
        }
        let inner = selection(&field["type"], types, depth + 1);
        if inner.is_empty() || depth == 0 {
            fields.push(format!("{name}{inner}"));
        }
    }
    format!(" {{ {} }}", fields.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(name: &str) -> Value {
        serde_json::json!({"kind": "SCALAR", "name": name})
    }

    #[test]
    fn every_operation_of_the_schema_becomes_a_request() {
        let user = serde_json::json!({"kind": "OBJECT", "name": "User"});
        let answer = serde_json::json!({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "users", "type": {"kind": "LIST", "ofType": user}, "args": [
                    {"name": "filter", "type": scalar("String")},
                    {"name": "limit", "type": {"kind": "NON_NULL", "ofType": scalar("Int")}},
                    {"name": "order", "type": {"kind": "ENUM", "name": "Order"}}]},
                {"name": "deleteAll", "type": scalar("Int"), "args": [{"name": "reason", "type": scalar("String")}]},
                    {"name": "health", "type": scalar("String"), "args": []}]},
            {"kind": "OBJECT", "name": "Mutation", "fields": [
                {"name": "addUser", "type": user, "args": [
                    {"name": "user", "type": {"kind": "INPUT_OBJECT", "name": "NewUser"}}]},
                {"name": "deleteUser", "type": scalar("Boolean"), "args": [
                    {"name": "id", "type": scalar("ID")}]}]},
            {"kind": "OBJECT", "name": "User", "fields": [
                {"name": "name", "type": scalar("String"), "args": []},
                {"name": "friends", "type": {"kind": "LIST", "ofType": user}, "args": []}]},
            {"kind": "INPUT_OBJECT", "name": "NewUser", "inputFields": [
                {"name": "email", "type": scalar("String")}]},
            {"kind": "ENUM", "name": "Order", "enumValues": [{"name": "ASC"}]}
        ]}}});
        let url: url::Url = "http://t.test/graphql".parse().unwrap();
        let requests = operations(&url, answer.to_string().as_bytes(), |name| {
            !crate::looks_destructive(name)
        });
        let documents: Vec<String> = requests.iter().filter_map(document).collect();
        assert_eq!(
            documents,
            [
                "query { users(filter: \"vane\", limit: 1, order: ASC) { __typename name friends { __typename name } } }",
                "mutation { addUser(user: {email: \"vane@example.com\"}) { __typename name friends { __typename name } } }",
            ]
        );
        assert!(operations(&url, b"{\"errors\":[]}", |_| true).is_empty());
    }

    #[test]
    fn endpoints_are_recognised_by_address() {
        for (path, expected) in [
            ("/graphql", true),
            ("/api/graphql/", true),
            ("/gql", true),
            ("/js/graphql.js", false),
            ("/users", false),
        ] {
            let url = format!("http://t.test{path}").parse().unwrap();
            assert_eq!(is_endpoint(&url), expected, "{path}");
        }
    }
}
