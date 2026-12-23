//! GraphQL schemas written as text (`type Query { … }`), turned into the
//! shape of an introspection answer, which the crawler already understands.

use anyhow::{bail, Result};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Name(String),
    Mark(char),
    /// Strings and numbers, which only occur as default values.
    Other,
}

fn tokens(input: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some(c) = rest.chars().next() {
        let used = match c {
            '#' => rest.find('\n').unwrap_or(rest.len()),
            '"' if rest.starts_with("\"\"\"") => {
                // Descriptions; not kept.
                let end = rest[3..].find("\"\"\"").map_or(rest.len(), |e| e + 6);
                out.push(Token::Other);
                end
            }
            '"' => {
                let mut escaped = false;
                let end = rest[1..].find(|c| {
                    let ends = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    ends
                });
                out.push(Token::Other);
                end.map_or(rest.len(), |e| e + 2)
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                out.push(Token::Name(rest[..end].to_string()));
                end
            }
            c if c.is_ascii_digit() || c == '-' => {
                out.push(Token::Other);
                rest[1..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-')))
                    .map_or(rest.len(), |e| e + 1)
            }
            c => {
                if !c.is_whitespace() && c != ',' && c != '\u{feff}' {
                    out.push(Token::Mark(c));
                }
                c.len_utf8()
            }
        };
        rest = &rest[used..];
    }
    out
}

/// A type while the kinds of the names in it are not known yet.
#[derive(Debug, Clone)]
enum Type {
    Named(String),
    List(Box<Type>),
    Required(Box<Type>),
}

struct Field {
    name: String,
    arguments: Vec<(String, Type)>,
    kind: Type,
}

#[derive(Default)]
struct Definition {
    kind: &'static str,
    name: String,
    fields: Vec<Field>,
    values: Vec<String>,
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn take(&mut self, mark: char) -> bool {
        let found = self.peek() == Some(&Token::Mark(mark));
        self.at += found as usize;
        found
    }

    fn name(&mut self) -> Option<String> {
        match self.peek() {
            Some(Token::Name(name)) => {
                let name = name.clone();
                self.at += 1;
                Some(name)
            }
            _ => None,
        }
    }

    /// Skip everything up to the end of a bracket that was just opened.
    fn skip_group(&mut self) {
        let mut open = 1;
        while open > 0 {
            match self.peek() {
                Some(Token::Mark('(' | '{' | '[')) => open += 1,
                Some(Token::Mark(')' | '}' | ']')) => open -= 1,
                None => return,
                _ => {}
            }
            self.at += 1;
        }
    }

    /// A default value and directives after a field or argument.
    fn skip_extras(&mut self) {
        loop {
            if self.take('=') {
                if self.take('[') || self.take('{') {
                    self.skip_group();
                } else {
                    self.take('$');
                    self.at += 1;
                }
            } else if self.take('@') {
                self.name();
                if self.take('(') {
                    self.skip_group();
                }
            } else {
                return;
            }
        }
    }

    fn kind(&mut self, depth: usize) -> Option<Type> {
        let inner = if self.take('[') {
            if depth > 16 {
                return None;
            }
            let inner = self.kind(depth + 1)?;
            self.take(']');
            Type::List(Box::new(inner))
        } else {
            Type::Named(self.name()?)
        };
        Some(match self.take('!') {
            true => Type::Required(Box::new(inner)),
            false => inner,
        })
    }

    /// Fields up to the closing `end`.
    fn fields(&mut self, end: char) -> Vec<Field> {
        let mut out = Vec::new();
        while self.peek().is_some() && !self.take(end) {
            let Some(name) = self.name() else {
                self.at += 1; // a description
                continue;
            };
            let arguments = match self.take('(') {
                true => self
                    .fields(')')
                    .into_iter()
                    .map(|f| (f.name, f.kind))
                    .collect(),
                false => Vec::new(),
            };
            if !self.take(':') {
                continue;
            }
            let Some(kind) = self.kind(0) else { continue };
            self.skip_extras();
            out.push(Field {
                name,
                arguments,
                kind,
            });
        }
        out
    }

    fn values(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while self.peek().is_some() && !self.take('}') {
            match self.name() {
                Some(name) => {
                    out.push(name);
                    self.skip_extras();
                }
                None => self.at += 1,
            }
        }
        out
    }
}

fn written(kind: &Type, known: &[Definition]) -> Value {
    match kind {
        Type::List(inner) => json!({"kind": "LIST", "ofType": written(inner, known)}),
        Type::Required(inner) => json!({"kind": "NON_NULL", "ofType": written(inner, known)}),
        Type::Named(name) => {
            let found = known.iter().find(|d| d.name == *name);
            json!({"kind": found.map_or("SCALAR", |d| d.kind), "name": name})
        }
    }
}

/// The schema `input` as the JSON an introspection query would return. A
/// saved introspection answer is passed on, with or without its `data`.
pub fn graphql_schema_to_introspection(input: &str) -> Result<String> {
    if let Ok(saved) = serde_json::from_str::<Value>(input.trim_start_matches('\u{feff}')) {
        if saved.pointer("/data/__schema").is_some() {
            return Ok(saved.to_string());
        }
        if saved.get("__schema").is_some() {
            return Ok(json!({ "data": saved }).to_string());
        }
        bail!("the JSON file has no `__schema`");
    }
    let mut parser = Parser {
        tokens: tokens(input),
        at: 0,
    };
    let mut roots = [
        ("query", "Query".to_string()),
        ("mutation", "Mutation".into()),
    ];
    let mut known: Vec<Definition> = Vec::new();
    while parser.peek().is_some() {
        let Some(word) = parser.name() else {
            // A directive's definition or a description.
            if !parser.take('{') && !parser.take('(') {
                parser.at += 1;
            } else {
                parser.skip_group();
            }
            continue;
        };
        let kind = match word.as_str() {
            "type" => "OBJECT",
            "interface" => "INTERFACE",
            "input" => "INPUT_OBJECT",
            "enum" => "ENUM",
            "union" => "UNION",
            "schema" => {
                parser.skip_extras();
                if parser.take('{') {
                    for field in parser.fields('}') {
                        if let Type::Named(name) = field.kind {
                            for (root, current) in &mut roots {
                                if *root == field.name {
                                    current.clone_from(&name);
                                }
                            }
                        }
                    }
                }
                continue;
            }
            _ => continue,
        };
        let Some(name) = parser.name() else { continue };
        // `implements A & B`, directives
        while let Some(token) = parser.peek() {
            let starts_next = matches!(token, Token::Name(n)
                if ["type", "interface", "input", "enum", "union", "scalar", "schema", "extend", "directive"].contains(&n.as_str()));
            if *token == Token::Mark('{') || starts_next {
                break;
            }
            if parser.take('@') {
                parser.name();
                if parser.take('(') {
                    parser.skip_group();
                }
            } else {
                parser.at += 1;
            }
        }
        let mut definition = Definition {
            kind,
            name,
            ..Default::default()
        };
        if kind != "UNION" && parser.take('{') {
            match kind {
                "ENUM" => definition.values = parser.values(),
                _ => definition.fields = parser.fields('}'),
            }
        }
        // `extend type Query { … }`
        match known.iter_mut().find(|d| d.name == definition.name) {
            Some(first) => {
                first.fields.extend(definition.fields);
                first.values.extend(definition.values);
            }
            None => known.push(definition),
        }
    }
    if !known
        .iter()
        .any(|d| roots.iter().any(|(_, r)| *r == d.name))
    {
        bail!("the GraphQL schema has neither queries nor mutations");
    }
    let types: Vec<Value> = known
        .iter()
        .map(|d| {
            let fields: Vec<Value> = d
                .fields
                .iter()
                .map(|f| {
                    let arguments: Vec<Value> = f
                        .arguments
                        .iter()
                        .map(|(n, t)| json!({"name": n, "type": written(t, &known)}))
                        .collect();
                    json!({"name": f.name, "args": arguments, "type": written(&f.kind, &known)})
                })
                .collect();
            let values: Vec<Value> = d.values.iter().map(|v| json!({"name": v})).collect();
            let place = match d.kind {
                "INPUT_OBJECT" => "inputFields",
                _ => "fields",
            };
            json!({"kind": d.kind, "name": d.name, place: fields, "enumValues": values})
        })
        .collect();
    Ok(json!({"data": {"__schema": {
        "queryType": {"name": roots[0].1},
        "mutationType": {"name": roots[1].1},
        "types": types,
    }}})
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_text_becomes_an_introspection_answer() {
        let schema = r#"
            """The start: type Fake { x: Int }"""
            schema { query: Root }
            directive @auth(role: String = "a") on FIELD_DEFINITION
            type Root implements Node & Other @key(fields: "id") {
              "one user" user(id: ID!, tags: [String!] = ["a"], by: Order = ASC): User @auth(role: "x")
              # comment
              count: Int!
            }
            extend type Root { more(f: Filter): [User] }
            type User { name: String }
            input Filter { text: String = "}" , max: Int = -1 }
            enum Order { ASC DESC @deprecated }
            union Any = User | Root
            scalar Date
        "#;
        let answer: Value =
            serde_json::from_str(&graphql_schema_to_introspection(schema).unwrap()).unwrap();
        let schema = &answer["data"]["__schema"];
        assert_eq!(schema["queryType"]["name"], "Root");
        let find = |name: &str| {
            let types = schema["types"].as_array().unwrap();
            types.iter().find(|t| t["name"] == name).unwrap().clone()
        };
        let fields = find("Root")["fields"].clone();
        let names: Vec<&str> = fields
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["name"].as_str())
            .collect();
        assert_eq!(names, ["user", "count", "more"]);
        assert_eq!(fields[0]["args"][0]["type"]["kind"], "NON_NULL");
        assert_eq!(fields[0]["args"][1]["type"]["ofType"]["kind"], "NON_NULL");
        assert_eq!(fields[0]["args"][2]["type"]["kind"], "ENUM");
        assert_eq!(fields[0]["type"]["kind"], "OBJECT");
        assert_eq!(find("Filter")["inputFields"][1]["name"], "max");
        assert_eq!(find("Order")["enumValues"][1]["name"], "DESC");

        assert!(graphql_schema_to_introspection("type A { b: Int }").is_err());
        let saved = r#"{"__schema":{"types":[]}}"#;
        assert!(graphql_schema_to_introspection(saved)
            .unwrap()
            .starts_with("{\"data\""));
    }
}
