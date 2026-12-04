use pq_core::evidence::freshness::FreshnessRequirement;

use crate::evidence::Evidence;
use crate::model::{HttpEvidence, PageSignals};

use crate::providers::match_http_header_vendor;

/// Caller-side staleness bound for this path (matches the default policy window).
const POLICY_BOUND_SECS: u64 = 86400;

/// Akamai diagnostic request headers: with these enabled the edge echoes
/// back vendor-specific response headers. Non-Akamai servers ignore them.
/// They affect the response, so they are part of the collection identity.
const PRAGMA: &str = "akamai-x-cache-on, akamai-x-get-request-id, akamai-x-check-cacheable";

fn ascii_lower(text: &str) -> String {
    text.chars().map(|c| c.to_ascii_lowercase()).collect()
}

pub(crate) fn probe_http(
    evidence: &Evidence,
    host: &str,
) -> (Option<HttpEvidence>, Option<PageSignals>) {
    let url = format!("https://{host}/");
    let request = match pq_core::evidence::collectors::http_collector::HttpRequest_::get(&url) {
        Ok(request) => pq_core::evidence::collectors::http_collector::HttpRequest_ {
            headers: vec![("pragma".to_string(), PRAGMA.to_string())],
            ..request
        },
        Err(_) => return (None, None),
    };
    let outcome = evidence.scan.collect(
        &evidence.http,
        request,
        FreshnessRequirement::MaxAge(std::time::Duration::from_secs(POLICY_BOUND_SECS)),
    );
    let Ok(outcome) = outcome else {
        // TLS endpoint unreachable or certificate does not match the name:
        // the HTTP page may still carry the organization's own content.
        return (None, http_page_signals(host));
    };
    // 4xx/5xx responses are still edge responses; keep their headers. The
    // observation preserves them; a stored failure falls back to nothing.
    let Some(observation) = outcome.data else {
        return (None, http_page_signals(host));
    };
    let header_names: Vec<String> = observation.headers.iter().map(|(k, _)| k.clone()).collect();
    let evidence_out = http_evidence(&header_names);
    let body = String::from_utf8_lossy(&observation.body).into_owned();
    let page = (!body.is_empty()).then(|| page_signals(&body));
    let page = page.or_else(|| http_page_signals(host));
    (evidence_out, page)
}

/// Cap for the plain-HTTP fallback body: sector signals live in the page
/// head and first kilobyte of text, far below this bound.
const HTTP_FALLBACK_BODY_CAP: u64 = 512 * 1024;

/// Page signals from the plain-HTTP index page. Some small sites serve
/// their content only over HTTP: their TLS endpoint terminates on a
/// shared-hosting certificate that does not match the scanned name, so
/// the verified HTTPS attempt yields no body at all. The HTTP page is
/// then the only representation of the organization's own content —
/// used for sector signals only, never as TLS measurement evidence.
/// Parking shells (hosting framesets) parse to empty signals and are
/// dropped here.
fn http_page_signals(host: &str) -> Option<PageSignals> {
    use std::io::Read as _;
    let agent: ureq::Agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let response = agent.get(&format!("http://{host}/")).call().ok()?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(HTTP_FALLBACK_BODY_CAP)
        .read_to_end(&mut body)
        .ok()?;
    let page = page_signals(&String::from_utf8_lossy(&body));
    (!page.is_empty()).then_some(page)
}

pub(crate) fn page_signals(html: &str) -> PageSignals {
    let lower = ascii_lower(html);

    // Frameset documents carry none of the organization's own content —
    // they are shells (often hosting parking pages) pointing elsewhere.
    // Their stray anchor text would only mislead the sector classifier.
    if lower.contains("<frameset") {
        return PageSignals::default();
    }

    let title = tag_contents(html, &lower, "<title", "</title>");
    let meta_description = meta_content(html, &lower, "name", "description");
    let og_title = meta_content(html, &lower, "property", "og:title");
    let og_description = meta_content(html, &lower, "property", "og:description");
    let industry = jsonld_industry(html, &lower);
    let headings = headings(html, &lower);
    let excerpt = excerpt(html, &lower);

    PageSignals {
        title,
        meta_description,
        og_title,
        og_description,
        industry,
        headings,
        excerpt,
    }
}

/// Contents of the first `<tag ...>...</tag>` occurrence, found via the
/// pre-lowercased copy so the returned slice keeps the original casing.
fn tag_contents(html: &str, lower: &str, open: &str, close: &str) -> Option<String> {
    let start = lower.find(open)?;
    let after_open = lower[start..].find('>')? + start + 1;
    let end = lower[after_open..].find(close)? + after_open;
    let text = html[after_open..end].trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// `content` attribute of the first `<meta>` tag whose `name`/`property`
/// attribute equals `key_value`.
fn meta_content(html: &str, lower: &str, attr: &str, key_value: &str) -> Option<String> {
    let mut offset = 0;
    while let Some(found) = lower[offset..].find("<meta") {
        let start = offset + found;
        let end = lower[start..].find('>')? + start;
        let tag_lower = &lower[start..=end];
        let boundary = format!("{attr}=\"{key_value}\"");
        let matches = tag_lower.contains(&boundary)
            || tag_lower.contains(&format!("{attr} = \"{key_value}\""));
        if matches && let Some(content) = tag_attribute_value(&html[start..=end], "content") {
            return (!content.is_empty()).then_some(content);
        }
        offset = start + 5;
    }
    None
}

/// Value of `attribute="value"` inside one raw tag, original casing.
fn tag_attribute_value(raw_tag: &str, attribute: &str) -> Option<String> {
    let lower = ascii_lower(raw_tag);
    let needle = format!("{attribute}=\"");
    let position = lower.find(&needle)? + needle.len();
    let rest = &raw_tag[position..];
    let end = rest.find('"')?;
    let value = rest[..end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// `industry` or `@type` string from the first parseable JSON-LD block.
fn jsonld_industry(html: &str, lower: &str) -> Option<String> {
    let marker = "application/ld+json";
    let mut offset = 0;
    while let Some(found) = lower[offset..].find(marker) {
        let start = offset + found;
        let block_open = lower[start..].find('>')? + start + 1;
        let block_close = lower[block_open..].find("</script>")? + block_open;
        if let Ok(value) =
            serde_json::from_str::<serde_json::Value>(html[block_open..block_close].trim())
            && let Some(industry) = value["industry"].as_str().or(value["@type"].as_str())
        {
            return (!industry.is_empty()).then(|| industry.to_string());
        }
        offset = block_close;
    }
    None
}

/// First H1/H2 heading texts, "; "-joined (capped at five).
fn headings(html: &str, lower: &str) -> Option<String> {
    let mut found = Vec::new();
    for tag in ["<h1", "<h2"] {
        let mut offset = 0;
        while let Some(start_rel) = lower[offset..].find(tag) {
            let start = offset + start_rel;
            let Some(after_open) = lower[start..].find('>') else {
                break;
            };
            let after_open = start + after_open + 1;
            let close = format!("</{}>", &tag[1..]);
            let Some(end_rel) = lower[after_open..].find(&close) else {
                break;
            };
            let end = after_open + end_rel;
            let text = html[after_open..end].trim();
            if !text.is_empty() {
                found.push(text.to_string());
            }
            offset = end + close.len();
            if found.len() >= 5 {
                return Some(found.join("; "));
            }
        }
    }
    (!found.is_empty()).then(|| found.join("; "))
}

/// First ~1 KB of visible body text: head, script and style content
/// removed, tags stripped, whitespace collapsed.
fn excerpt(html: &str, lower: &str) -> Option<String> {
    // Only the body is visible text; head carries title/meta scripts.
    let html = match lower.find("<body") {
        Some(start) => {
            let after_open = lower[start..].find('>').map(|p| start + p + 1);
            match after_open {
                Some(after_open) => {
                    let end = lower[after_open..]
                        .find("</body>")
                        .map(|p| after_open + p)
                        .unwrap_or(html.len());
                    &html[after_open..end]
                }
                None => html,
            }
        }
        None => html,
    };
    let lower = ascii_lower(html);
    let mut cleaned = String::with_capacity(html.len());
    let mut offset = 0;
    loop {
        match lower[offset..].find('<').map(|p| offset + p) {
            Some(start) => {
                cleaned.push_str(&html[offset..start]);
                let after_open = lower[start..]
                    .find('>')
                    .map(|p| start + p + 1)
                    .unwrap_or(html.len());
                let open = &lower[start..after_open.min(lower.len())];
                let close = if open.starts_with("<script") {
                    "</script>"
                } else if open.starts_with("<style") {
                    "</style>"
                } else {
                    ""
                };
                if close.is_empty() {
                    offset = after_open;
                    let name: String = open[1..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .collect();
                    if matches!(
                        name.as_str(),
                        "h1" | "h2" | "h3" | "p" | "div" | "li" | "br" | "tr" | "section"
                    ) {
                        cleaned.push('\n');
                    }
                } else {
                    offset = lower[after_open..]
                        .find(close)
                        .map(|p| after_open + p + close.len())
                        .unwrap_or(html.len());
                }
            }
            None => {
                cleaned.push_str(&html[offset..]);
                break;
            }
        }
    }
    let mut result = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut end = 1024.min(result.len());
    while !result.is_char_boundary(end) {
        end -= 1;
    }
    result.truncate(end);
    (!result.is_empty()).then_some(result)
}

/// The evidence from a set of observed header names: the first
/// alphabetically (for determinism, since header order is not) header
/// whose name is unambiguously vendor-specific. Generic headers such as
/// Server, Via or X-Cache never qualify.
pub(crate) fn http_evidence(header_names: &[String]) -> Option<HttpEvidence> {
    let mut matched: Vec<&str> = header_names
        .iter()
        .map(String::as_str)
        .filter(|name| match_http_header_vendor(name).is_some())
        .collect();
    matched.sort_unstable();
    matched.dedup();
    let name = matched.first()?;
    let vendor = match_http_header_vendor(name)?;
    Some(HttpEvidence {
        header: canonical_header_name(name),
        vendor,
    })
}

/// "x-akamai-request-id" -> "X-Akamai-Request-ID": short segments (id, ip)
/// upper-case whole, longer segments capitalize the first letter.
fn canonical_header_name(name: &str) -> String {
    name.split('-')
        .map(|segment| {
            if segment.len() <= 2 {
                segment.to_uppercase()
            } else {
                format!("{}{}", segment[..1].to_uppercase(), &segment[1..])
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Vendor;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn parking_frameset_parses_to_empty_signals() {
        // Shared-hosting parking shells (a frameset pointing at the
        // provider's landing page) must yield no signals at all — the
        // HTTP fallback drops them instead of feeding hosting copy to
        // the sector classifier.
        let frameset = r#"<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Frameset//EN">
<HTML><HEAD><TITLE></TITLE></HEAD>
<FRAMESET ROWS="*"><FRAME NORESIZE SRC="http://www.kei.pl/landing/domyslna">
<NOFRAMES><BODY><A HREF="http://www.kei.pl">Kei.pl</A></BODY></NOFRAMES></FRAMESET></HTML>"#;
        assert!(page_signals(frameset).is_empty());
    }

    #[test]
    fn akamai_is_identified_by_its_diagnostic_headers() {
        let evidence = http_evidence(&names(&[
            "server",
            "content-type",
            "x-cache",
            "x-akamai-request-id",
        ]))
        .expect("X-Akamai-Request-ID must match");
        assert_eq!(evidence.header, "X-Akamai-Request-ID");
        assert_eq!(evidence.vendor, Vendor::Akamai);
    }

    #[test]
    fn generic_headers_never_identify_a_vendor() {
        // Matching is on header names only, so a value like
        // "X-Cache: HIT from AkamaiGHost" can never count.
        assert_eq!(
            http_evidence(&names(&[
                "server",
                "via",
                "x-cache",
                "x-cache-remote",
                "age",
                "date"
            ])),
            None
        );
    }

    #[test]
    fn match_is_deterministic_across_several_vendor_headers() {
        let evidence =
            http_evidence(&names(&["x-akamai-session-info", "x-akamai-request-id"])).unwrap();
        assert_eq!(evidence.header, "X-Akamai-Request-ID");
    }

    #[test]
    fn header_names_are_canonicalized() {
        assert_eq!(
            canonical_header_name("x-akamai-request-id"),
            "X-Akamai-Request-ID"
        );
        assert_eq!(
            canonical_header_name("akamai-transformed"),
            "Akamai-Transformed"
        );
        assert_eq!(
            canonical_header_name("x-akamai-staging"),
            "X-Akamai-Staging"
        );
    }

    #[test]
    fn excerpt_truncates_on_char_boundary() {
        let html = format!("<body>{}óóóóóó</body>", "x".repeat(1020));
        let excerpt = page_signals(&html).excerpt.expect("excerpt present");
        assert_eq!(excerpt.len(), 1024);
        assert!(excerpt.ends_with("óó"));

        let html = format!("<body>{}óóóóóó</body>", "x".repeat(1021));
        let excerpt = page_signals(&html).excerpt.expect("excerpt present");
        assert_eq!(excerpt.len(), 1023);
        assert!(excerpt.ends_with("xó"));
    }

    #[test]
    fn extracts_all_signals_from_full_markup() {
        let html = r#"<html><head>
            <title>Meridian Bank — Online Banking</title>
            <meta name="description" content="Personal and business banking.">
            <meta property="og:title" content="Meridian Bank">
            <meta property="og:description" content="Banking for everyone.">
            <script type="application/ld+json">{"@type": "BankOrCreditUnion", "industry": "Finance"}</script>
        </head><body>
            <h1>Welcome to Meridian</h1><h2>Accounts</h2>
            <p>Open an account today with low fees and instant approval.</p>
        </body></html>"#;
        let signals = page_signals(html);
        assert_eq!(
            signals.title.as_deref(),
            Some("Meridian Bank — Online Banking")
        );
        assert_eq!(
            signals.meta_description.as_deref(),
            Some("Personal and business banking.")
        );
        assert_eq!(signals.og_title.as_deref(), Some("Meridian Bank"));
        assert_eq!(
            signals.og_description.as_deref(),
            Some("Banking for everyone.")
        );
        assert_eq!(signals.industry.as_deref(), Some("Finance"));
        assert_eq!(
            signals.headings.as_deref(),
            Some("Welcome to Meridian; Accounts")
        );
        assert_eq!(
            signals.excerpt.as_deref(),
            Some(
                "Welcome to Meridian Accounts Open an account today with low fees and instant approval."
            )
        );
        assert!(!signals.is_empty());
    }

    #[test]
    fn thin_shell_yields_nothing() {
        let html = r#"<!DOCTYPE html><html><head><title>allegro.pl</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>"#;
        let signals = page_signals(html);
        assert_eq!(signals.title.as_deref(), Some("allegro.pl"));
        assert_eq!(signals.meta_description, None);
        assert_eq!(signals.industry, None);
        assert_eq!(signals.headings, None);
        assert_eq!(signals.excerpt, None);
    }

    #[test]
    fn absent_meta_tags_do_not_panic() {
        let signals = page_signals("<html><body>plain text only</body></html>");
        assert_eq!(signals.title, None);
        assert_eq!(signals.excerpt.as_deref(), Some("plain text only"));
    }

    #[test]
    fn unicode_expanding_lowercase_does_not_desynchronize_offsets() {
        let title = "İstanbul Bank — Online Banking";
        let html = format!(
            r#"<html><head>
            <title>{title}</title>
            <meta name="description" content="Banking for everyone.">
        </head><body>
            <h1>Merhaba</h1>
            <p>{}İstanbul.</p>
        </body></html>"#,
            "İ".repeat(8)
        );
        let signals = page_signals(&html);
        assert_eq!(signals.title.as_deref(), Some(title));
        assert_eq!(
            signals.meta_description.as_deref(),
            Some("Banking for everyone.")
        );
        assert_eq!(signals.headings.as_deref(), Some("Merhaba"));
        assert!(signals.excerpt.unwrap().contains("İstanbul."));
    }
}
