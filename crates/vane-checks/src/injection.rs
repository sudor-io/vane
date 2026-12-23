//! Template and expression-language injection checks.
//!
//! Both checks prove *evaluation*, not reflection. The injected payload is an
//! arithmetic expression whose product is derived from the parameter itself,
//! so it is effectively unique: a response that contains the product while no
//! longer containing the literal payload was rendered by an engine that
//! computed the expression server-side.
//!
//! Two syntax families are probed:
//!
//! | Check | Payload shapes | Typical engines |
//! |---|---|---|
//! | `ssti.expression` | `{{a*b}}`, `<%= a*b %>`, Velocity `#set` | Jinja2, Twig, Nunjucks, ERB/EJS, Velocity |
//! | `el.expression` | `${a*b}`, `*{a*b}`, `#{a*b}`, `[[${a*b}]]` | JSP EL, Spring EL, Freemarker, Thymeleaf, JSF |
//!
//! A single confirmed probe per parameter stops the check: further payloads
//! would add requests without adding proof.

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::HttpExchange;
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::{InsertionPoint, Phase};

use crate::helpers::encode_splice;

pub fn injection_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(ServerTemplateInjection),
        Box::new(ExpressionLanguageInjection),
    ]
}

/// Syntax family a check probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Template,
    Expression,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Family::Template => "template-engine",
            Family::Expression => "expression-language",
        }
    }
}

/// Deterministic operands for one insertion point. The product is large and
/// parameter-specific, so an accidental match in an unrelated page is
/// vanishingly unlikely.
fn operands(ip: &InsertionPoint) -> (u64, u64) {
    // FNV-1a over the parameter name and its byte range.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in ip.name.bytes().chain(ip.range.start.to_le_bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let a = 100_003 + (h % 997);
    let b = 300_007 + ((h >> 21) % 991);
    (a, b)
}

/// One payload with the syntax family it targets.
struct Probe {
    payload: String,
}

fn probes(family: Family, a: u64, b: u64) -> Vec<Probe> {
    let payloads: Vec<String> = match family {
        Family::Template => vec![
            // Jinja2 / Twig / Nunjucks.
            format!("{{{{{a}*{b}}}}}"),
            // ERB / EJS / ASP / JSP scriptlets.
            format!("<%={a}*{b}%>"),
            // Velocity: assign then interpolate.
            format!("#set($vane={a}*{b})${{vane}}"),
            // doT, and engines that print with `=`.
            format!("{{{{={a}*{b}}}}}"),
        ],
        Family::Expression => vec![
            // JSP EL, Spring EL, Freemarker, Thymeleaf, Mako.
            format!("${{{a}*{b}}}"),
            // Thymeleaf selection expression.
            format!("*{{{a}*{b}}}"),
            // JSF deferred evaluation / SpEL. Deliberately only in this
            // family: `#{}` evaluated by a JSF-style engine is EL, and
            // keeping it out of the template probe avoids double-reporting.
            format!("#{{{a}*{b}}}"),
            // Thymeleaf inlined text syntax.
            format!("[[${{{a}*{b}}}]]"),
        ],
    };
    payloads
        .into_iter()
        .map(|payload| Probe { payload })
        .collect()
}

/// True when the response proves server-side evaluation: the product appears
/// and the literal payload does not (a reflection would contain the payload).
fn evaluated(body: &str, product: &str, payload: &str) -> bool {
    body.contains(product) && !body.contains(payload)
}

async fn run_family(
    ctx: &ActiveCheckContext<'_>,
    issue_def_id: u32,
    family: Family,
) -> Vec<Finding> {
    let Some(ip) = ctx.insertion_point else {
        return vec![];
    };
    let base = &ctx.exchange.request;
    let (a, b) = operands(ip);
    let product = (a * b).to_string();
    let base_body = ctx
        .exchange
        .response
        .as_ref()
        .map(|r| String::from_utf8_lossy(r.body()).into_owned())
        .unwrap_or_default();
    if base_body.contains(&product) {
        // The unmodified page already contains it; the probe cannot attribute.
        return vec![];
    }

    for probe in probes(family, a, b) {
        let value = crate::helpers::keep_argument(ip, &probe.payload);
        let request = ip.build_request(base, &encode_splice(ip, &value));
        let Ok(response) = ctx.http.send(request.clone()).await else {
            continue;
        };
        let body = String::from_utf8_lossy(response.body());
        if !evaluated(&body, &product, &probe.payload) {
            continue;
        }
        let mut f = ctx.finding(
            issue_def_id,
            format!(
                "Parameter '{}' was evaluated as {} syntax: payload '{}' returned the arithmetic product {product} instead of the literal expression.",
                ip.name,
                family.label(),
                probe.payload
            ),
            Confidence::Certain,
        );
        f.severity = Severity::High;
        f.parameter = Some(ip.name.clone());
        f.evidence = vec![
            ctx.exchange.clone(),
            HttpExchange::observed(request, response),
        ];
        return vec![f];
    }
    vec![]
}

struct ServerTemplateInjection;

impl ActiveCheck for ServerTemplateInjection {
    fn id(&self) -> &'static str {
        "ssti.expression"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        1052800
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(run_family(ctx, self.issue_def_id(), Family::Template))
    }
}

struct ExpressionLanguageInjection;

impl ActiveCheck for ExpressionLanguageInjection {
    fn id(&self) -> &'static str {
        "el.expression"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        1052448
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(run_family(ctx, self.issue_def_id(), Family::Expression))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::InsertionKind;

    fn ip(name: &str, start: usize) -> InsertionPoint {
        InsertionPoint::splice(
            InsertionKind::ParamUrl,
            name,
            b"x".to_vec(),
            start..start + 1,
        )
    }

    #[test]
    fn operands_are_unique_per_parameter_and_range() {
        let a = operands(&ip("q", 0));
        let b = operands(&ip("q", 100));
        let c = operands(&ip("name", 0));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(a.0 * a.1 > 1_000_000_000);
    }

    #[test]
    fn template_payloads_are_exact() {
        let p = probes(Family::Template, 111, 222);
        let rendered: Vec<&str> = p.iter().map(|p| p.payload.as_str()).collect();
        assert_eq!(
            rendered,
            vec![
                "{{111*222}}",
                "<%=111*222%>",
                "#set($vane=111*222)${vane}",
                "{{=111*222}}"
            ]
        );
    }

    #[test]
    fn expression_payloads_are_exact() {
        let p = probes(Family::Expression, 111, 222);
        let rendered: Vec<&str> = p.iter().map(|p| p.payload.as_str()).collect();
        assert_eq!(
            rendered,
            vec!["${111*222}", "*{111*222}", "#{111*222}", "[[${111*222}]]"]
        );
    }

    #[test]
    fn evaluation_requires_product_without_literal_payload() {
        assert!(evaluated("<p>24642</p>", "24642", "{{111*222}}"));
        // Reflection alone is not evaluation.
        assert!(!evaluated("<p>{{111*222}}</p>", "24642", "{{111*222}}"));
        // Both present: engine may have echoed the input elsewhere; ambiguous.
        assert!(!evaluated("24642 {{111*222}}", "24642", "{{111*222}}"));
        assert!(!evaluated("<p>nothing</p>", "24642", "{{111*222}}"));
    }
}
