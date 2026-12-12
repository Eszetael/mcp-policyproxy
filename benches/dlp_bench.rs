use criterion::{Criterion, criterion_group, criterion_main};
use mcp_policyproxy::dlp::Dlp;
use serde_json::json;

fn dlp_benchmark(c: &mut Criterion) {
    let dlp = Dlp::new(
        2 * 1024 * 1024,
        vec![
            "aws".into(),
            "github".into(),
            "slack_xox".into(),
            "anthropic".into(),
            "openai_proj".into(),
            "stripe".into(),
            "private_key".into(),
            "db_url".into(),
        ],
    );
    let payload = json!({"text": "ordinary source code, a UUID 550e8400-e29b-41d4-a716-446655440000, and a long benign payload ".repeat(128)});
    c.bench_function("dlp_1kbish", |b| b.iter(|| dlp.scan(&payload, true)));
}

criterion_group!(benches, dlp_benchmark);
criterion_main!(benches);
