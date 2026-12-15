use base64::Engine;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use mcp_policyproxy::dlp::Dlp;
use serde_json::{Value, json};

const BENIGN_UNIT: &str = "fn main() { let id = \"550e8400-e29b-41d4-a716-446655440000\"; \
let digest = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"; \
println!(\"{id} {digest}\"); } git log --oneline -n 20 && printf '%s' done\n";

fn detectors() -> Vec<String> {
    [
        "aws",
        "github",
        "slack_xox",
        "anthropic",
        "openai_proj",
        "stripe",
        "private_key",
        "db_url",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Build a payload whose serialized JSON size is approximately `target` bytes.
fn benign_payload(target: usize) -> Value {
    let mut text = String::with_capacity(target + BENIGN_UNIT.len());
    while text.len() < target {
        text.push_str(BENIGN_UNIT);
    }
    text.truncate(target);
    json!({"text": text})
}

fn dlp_benchmark(c: &mut Criterion) {
    let dlp = Dlp::new(2 * 1024 * 1024, detectors());

    let mut group = c.benchmark_group("dlp_benign");
    for (label, size) in [
        ("1KB", 1024usize),
        ("16KB", 16 * 1024),
        ("128KB", 128 * 1024),
    ] {
        let payload = benign_payload(size);
        group.bench_with_input(
            BenchmarkId::from_parameter(label),
            &payload,
            |b, payload| {
                b.iter(|| dlp.scan(payload, true));
            },
        );
    }
    group.finish();

    let mut encoded = c.benchmark_group("dlp_encoded");
    let secret = "AKIAIOSFODNN7EXAMPLE";
    let hex = secret
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let wrapped = {
        let plain = format!("{} {} {}", "A".repeat(40), secret, "B".repeat(40));
        let b64 = base64::engine::general_purpose::STANDARD.encode(plain.as_bytes());
        let mut text = String::new();
        for chunk in b64.as_bytes().chunks(76) {
            text.push_str(std::str::from_utf8(chunk).unwrap());
            text.push('\n');
        }
        text
    };
    let payload = json!({"hex": hex, "wrapped": wrapped, "text": BENIGN_UNIT.repeat(4)});
    encoded.bench_with_input(
        BenchmarkId::from_parameter("1KB_encoded"),
        &payload,
        |b, payload| b.iter(|| dlp.scan(payload, true)),
    );
    encoded.finish();

    let mut redos = c.benchmark_group("dlp_redos");
    // 100 KB of pathological input: an unterminated PEM header followed by a
    // long run of characters that every detector prefix filter must reject
    // without catastrophic backtracking.
    let mut pathological = String::from("-----BEGIN PRIVATE KEY-----\n");
    pathological.push_str(&"A".repeat(100 * 1024));
    pathological.push_str("://postgres://user:pass@host");
    let payload = json!({"text": pathological});
    redos.bench_with_input(
        BenchmarkId::from_parameter("100KB_pathological"),
        &payload,
        |b, payload| b.iter(|| dlp.scan(payload, true)),
    );
    redos.finish();
}

criterion_group!(benches, dlp_benchmark);
criterion_main!(benches);
