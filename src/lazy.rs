use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct SearchTool {
    pub server: String,
    pub name: String,
    pub description: String,
    pub schema: Value,
}

pub fn search_tools(tools: &[SearchTool], query: &str, limit: usize) -> Vec<SearchTool> {
    let query_terms = tokenize(query);
    if query_terms.is_empty() {
        return Vec::new();
    }
    let mut df: HashMap<String, usize> = HashMap::new();
    let docs: Vec<Vec<String>> = tools
        .iter()
        .map(|t| tokenize(&format!("{} {} {}", t.server, t.name, t.description)))
        .collect();
    for doc in &docs {
        for term in doc.iter().collect::<HashSet<_>>() {
            *df.entry(term.clone()).or_default() += 1;
        }
    }
    let avg_len = docs.iter().map(Vec::len).sum::<usize>() as f64 / docs.len().max(1) as f64;
    let total = docs.len().max(1) as f64;
    let mut scored = tools
        .iter()
        .zip(docs)
        .map(|(tool, doc)| {
            let mut frequencies = HashMap::<&str, usize>::new();
            for token in &doc {
                *frequencies.entry(token).or_default() += 1;
            }
            let mut score = 0.0;
            for term in &query_terms {
                let tf = *frequencies.get(term.as_str()).unwrap_or(&0) as f64;
                if tf == 0.0 {
                    continue;
                }
                let idf = ((total - *df.get(term).unwrap_or(&0) as f64 + 0.5)
                    / (*df.get(term).unwrap_or(&0) as f64 + 0.5)
                    + 1.0)
                    .ln();
                score += idf * tf * 2.2
                    / (tf + 1.2 * (0.25 + 0.75 * doc.len() as f64 / avg_len.max(1.0)));
            }
            let key_text = format!(
                "{} {}",
                tool.server.to_lowercase(),
                tool.name.to_lowercase()
            );
            for term in &query_terms {
                if key_text.contains(term) {
                    score *= 1.35;
                }
            }
            (score, tool.clone())
        })
        .collect::<Vec<_>>();
    scored.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.server.cmp(&b.1.server))
            .then_with(|| a.1.name.cmp(&b.1.name))
    });
    scored
        .into_iter()
        .filter(|(score, _)| *score > 0.0)
        .take(limit.clamp(1, 10))
        .map(|(_, tool)| tool)
        .collect()
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && previous_lower && !current.is_empty() {
                tokens.push(current.to_lowercase());
                current.clear();
            }
            current.push(ch);
            previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !current.is_empty() {
                tokens.push(current.to_lowercase());
                current.clear();
            }
            previous_lower = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current.to_lowercase());
    }
    tokens
}

pub fn find_tool_result(connected: &str, matches: &[SearchTool]) -> Value {
    json!({
        "connected_servers": connected,
        "tools": matches.iter().map(|tool| json!({
            "server": tool.server, "tool": tool.name, "name": format!("{}__{}", tool.server, tool.name),
            "description": tool.description, "inputSchema": tool.schema
        })).collect::<Vec<_>>()
    })
}
