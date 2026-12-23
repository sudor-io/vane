//! SOAP services from their WSDL 1.1 description.
//!
//! Every operation with a SOAP binding becomes one `POST` with a filled-in
//! envelope. Types are followed within the file; imports are not loaded.

use std::collections::HashSet;

use anyhow::{bail, Context, Result};
use roxmltree::{Document, Node};
use url::Url;
use vane_core::http::Request;

use crate::plain_request;

const MAX_DEPTH: usize = 8;
const SOAP12: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";

/// The part after the prefix of `tns:Name`.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    children(node, name).next()
}

fn children<'a, 'i, 'n>(
    node: Node<'a, 'i>,
    name: &'n str,
) -> impl Iterator<Item = Node<'a, 'i>> + use<'a, 'i, 'n> {
    node.children()
        .filter(move |n| n.is_element() && n.tag_name().name() == name)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

/// A value of the simple type `kind` for something called `name`.
fn sample(kind: &str, name: &str) -> &'static str {
    let name = name.to_ascii_lowercase();
    match local(kind) {
        "int" | "integer" | "long" | "short" | "byte" | "decimal" | "float" | "double"
        | "unsignedInt" | "unsignedLong" | "unsignedShort" | "unsignedByte" | "positiveInteger"
        | "nonNegativeInteger" => "1",
        "boolean" => "true",
        "date" => "2024-01-15",
        "dateTime" => "2024-01-15T10:00:00Z",
        "time" => "10:00:00",
        "base64Binary" => "dmFuZQ==",
        "anyURI" => "https://example.com/",
        _ if name.contains("mail") => "vane@example.com",
        _ if name.ends_with("id") => "1",
        _ => "vane",
    }
}

struct Service<'a, 'i> {
    document: &'a Document<'i>,
}

impl<'a, 'i> Service<'a, 'i> {
    /// A definition directly below `definitions`.
    fn part(&self, kind: &str, name: &str) -> Option<Node<'a, 'i>> {
        children(self.document.root_element(), kind)
            .find(|n| n.attribute("name") == Some(local(name)))
    }

    /// A named element or type at the top of a schema.
    fn schema(&self, kinds: &[&str], name: &str) -> Option<Node<'a, 'i>> {
        self.document
            .descendants()
            .filter(|n| n.tag_name().name() == "schema")
            .flat_map(|s| s.children())
            .find(|n| {
                kinds.contains(&n.tag_name().name()) && n.attribute("name") == Some(local(name))
            })
    }

    /// `<name>…</name>` for an element declaration.
    fn element(&self, node: Node<'a, 'i>, depth: usize) -> String {
        if let Some(target) = node.attribute("ref") {
            return match self.schema(&["element"], target) {
                Some(found) if depth < MAX_DEPTH => self.element(found, depth + 1),
                _ => String::new(),
            };
        }
        let Some(name) = node.attribute("name") else {
            return String::new();
        };
        let content = match node.attribute("type") {
            Some(kind) => self.typed(kind, name, depth),
            None => match child(node, "complexType").or(child(node, "simpleType")) {
                Some(inline) => self.content(inline, name, depth),
                None => String::new(),
            },
        };
        format!("<{name}>{content}</{name}>")
    }

    fn typed(&self, kind: &str, name: &str, depth: usize) -> String {
        match self.schema(&["complexType", "simpleType"], kind) {
            Some(found) if depth < MAX_DEPTH => self.content(found, name, depth + 1),
            Some(_) => String::new(), // a type that contains itself
            None => sample(kind, name).to_string(),
        }
    }

    /// What goes inside an element of this type.
    fn content(&self, node: Node<'a, 'i>, name: &str, depth: usize) -> String {
        if node.tag_name().name() == "simpleType" {
            let restriction = child(node, "restriction");
            let first = restriction
                .and_then(|r| child(r, "enumeration"))
                .and_then(|e| e.attribute("value"));
            let base = restriction.and_then(|r| r.attribute("base"));
            return match first {
                Some(value) => escape(value),
                None => sample(base.unwrap_or("string"), name).to_string(),
            };
        }
        let mut out = String::new();
        for part in node.children().filter(Node::is_element) {
            match part.tag_name().name() {
                "element" => out.push_str(&self.element(part, depth + 1)),
                "choice" => {
                    let first = part.children().find(Node::is_element);
                    out.push_str(&first.map_or(String::new(), |e| self.element(e, depth + 1)));
                }
                "extension" => {
                    if let Some(base) = part.attribute("base") {
                        out.push_str(&self.typed(base, name, depth + 1));
                    }
                    out.push_str(&self.content(part, name, depth));
                }
                "sequence" | "all" | "complexContent" | "simpleContent" | "restriction" => {
                    out.push_str(&self.content(part, name, depth));
                }
                _ => {}
            }
        }
        out
    }

    /// The body of the envelope for `operation` of a port type.
    fn body(&self, operation: Node<'a, 'i>, rpc: bool, namespace: &str) -> String {
        let name = operation.attribute("name").unwrap_or_default();
        let message = child(operation, "input")
            .and_then(|input| input.attribute("message"))
            .and_then(|message| self.part("message", message));
        let mut out = String::new();
        for part in message.into_iter().flat_map(|m| children(m, "part")) {
            let part_name = part.attribute("name").unwrap_or("parameter");
            if let Some(kind) = part.attribute("type") {
                let content = self.typed(kind, part_name, 0);
                out.push_str(&format!("<{part_name}>{content}</{part_name}>"));
            } else if let Some(found) = part
                .attribute("element")
                .and_then(|e| self.schema(&["element"], e))
            {
                out.push_str(&self.element(found, 0));
            }
        }
        let namespace = escape(namespace);
        if rpc || out.is_empty() {
            return format!("<{name} xmlns=\"{namespace}\">{out}</{name}>");
        }
        // The namespace belongs on the outermost element.
        match out.find('>') {
            Some(end) => format!("{} xmlns=\"{namespace}\"{}", &out[..end], &out[end..]),
            None => out,
        }
    }
}

/// One request per SOAP operation, sent to the host of `target`.
pub fn import_wsdl_str(input: &str, target: &Url) -> Result<Vec<Request>> {
    let document = Document::parse(input.trim_start_matches('\u{feff}')).context("invalid XML")?;
    let root = document.root_element();
    if root.tag_name().name() != "definitions" {
        bail!("not a WSDL 1.1 document: the root element is not `definitions`");
    }
    let service = Service {
        document: &document,
    };
    let own_namespace = root.attribute("targetNamespace").unwrap_or_default();
    let schema_namespace = document
        .descendants()
        .filter(|n| n.tag_name().name() == "schema")
        .find_map(|n| n.attribute("targetNamespace"))
        .unwrap_or(own_namespace);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for port in children(root, "service").flat_map(|s| children(s, "port")) {
        let Some(address) = child(port, "address").and_then(|a| a.attribute("location")) else {
            continue;
        };
        let path = match address.parse::<Url>() {
            Ok(url) => url[url::Position::BeforePath..url::Position::AfterQuery].to_string(),
            Err(_) => format!("/{}", address.trim_start_matches('/')),
        };
        let Ok(url) = target.join(&path) else {
            continue;
        };
        let Some(binding) = port
            .attribute("binding")
            .and_then(|b| service.part("binding", b))
        else {
            continue;
        };
        // A binding for plain HTTP has an element of the same name.
        let Some(soap) = child(binding, "binding").filter(|b| {
            b.tag_name()
                .namespace()
                .is_some_and(|n| n.contains("/wsdl/soap"))
        }) else {
            continue;
        };
        let new_version = soap.tag_name().namespace() == Some(SOAP12);
        let port_type = binding
            .attribute("type")
            .and_then(|t| service.part("portType", t));
        for bound in children(binding, "operation") {
            let name = bound.attribute("name").unwrap_or_default();
            let Some(operation) = port_type
                .and_then(|p| children(p, "operation").find(|o| o.attribute("name") == Some(name)))
            else {
                continue;
            };
            // Both versions of SOAP lead to the same code.
            if !seen.insert((url.path().to_string(), name.to_string())) {
                continue;
            }
            let details = child(bound, "operation");
            let action = details
                .and_then(|o| o.attribute("soapAction"))
                .unwrap_or_default()
                .replace(['\r', '\n', '"'], "");
            let style = details
                .and_then(|o| o.attribute("style"))
                .or(soap.attribute("style"));
            let rpc = style == Some("rpc");
            let namespace = if rpc { own_namespace } else { schema_namespace };
            let body = service.body(operation, rpc, namespace);
            let envelope = match new_version {
                true => "http://www.w3.org/2003/05/soap-envelope",
                false => "http://schemas.xmlsoap.org/soap/envelope/",
            };
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"{envelope}\"><soap:Body>{body}</soap:Body></soap:Envelope>"
            );
            let headers: Vec<(String, String)> = match new_version {
                true => vec![(
                    "Content-Type".into(),
                    format!("application/soap+xml; charset=utf-8; action=\"{action}\""),
                )],
                false => vec![
                    ("Content-Type".into(), "text/xml; charset=utf-8".into()),
                    ("SOAPAction".into(), format!("\"{action}\"")),
                ],
            };
            out.push(plain_request("POST", &url, &headers, xml.as_bytes()));
        }
    }
    if out.is_empty() {
        bail!("the WSDL document describes no SOAP operation");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WSDL: &str = r#"<?xml version="1.0"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:shop" targetNamespace="urn:shop">
 <wsdl:types><xs:schema targetNamespace="urn:shop">
  <xs:element name="Find"><xs:complexType><xs:sequence>
    <xs:element name="itemId" type="xs:int"/>
    <xs:element name="filter" type="t:Filter"/>
  </xs:sequence></xs:complexType></xs:element>
  <xs:complexType name="Filter"><xs:sequence>
    <xs:element name="email" type="xs:string"/>
    <xs:element name="order" type="t:Order"/>
    <xs:element name="next" type="t:Filter"/>
  </xs:sequence></xs:complexType>
  <xs:simpleType name="Order"><xs:restriction base="xs:string"><xs:enumeration value="asc"/></xs:restriction></xs:simpleType>
 </xs:schema></wsdl:types>
 <wsdl:message name="FindIn"><wsdl:part name="p" element="t:Find"/></wsdl:message>
 <wsdl:portType name="Shop"><wsdl:operation name="Find"><wsdl:input message="t:FindIn"/></wsdl:operation></wsdl:portType>
 <wsdl:binding name="ShopSoap" type="t:Shop"><soap:binding style="document"/>
  <wsdl:operation name="Find"><soap:operation soapAction="urn:shop/Find"/></wsdl:operation></wsdl:binding>
 <wsdl:service name="S"><wsdl:port name="P" binding="t:ShopSoap"><soap:address location="https://prod.example.test/ws/shop"/></wsdl:port></wsdl:service>
</wsdl:definitions>"#;

    #[test]
    fn operations_become_envelopes() {
        let target = "http://127.0.0.1:8300/".parse().unwrap();
        let found = import_wsdl_str(WSDL, &target).unwrap();
        assert_eq!(found.len(), 1);
        let r = &found[0];
        assert_eq!(r.url.as_str(), "http://127.0.0.1:8300/ws/shop");
        assert_eq!(r.header("soapaction"), Some("\"urn:shop/Find\""));
        let body = String::from_utf8_lossy(r.body()).into_owned();
        assert!(body.contains("<soap:Body><Find xmlns=\"urn:shop\"><itemId>1</itemId><filter><email>vane@example.com</email><order>asc</order><next>"), "{body}");
        assert!(Document::parse(&body).is_ok(), "{body}");
        assert!(import_wsdl_str("<a/>", &target).is_err());
    }
}
