use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Default)]
pub struct Session {
    pub labels: BTreeSet<String>,
    pub secret_seen: bool,
    /// Keyed HMAC fingerprints of every secret observed in this session.
    pub secret_fingerprints: HashSet<String>,
    pub elicitation_supported: bool,
}

impl Session {
    pub fn add_labels(&mut self, labels: impl IntoIterator<Item = String>) {
        self.labels.extend(labels);
    }
}
