use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Default)]
pub struct Session {
    pub labels: BTreeSet<String>,
    pub secret_seen: bool,
    pub secret_fingerprints: Vec<String>,
    pub elicitation_supported: bool,
    pub denied_tools: HashSet<(String, String)>,
}

impl Session {
    pub fn add_labels(&mut self, labels: impl IntoIterator<Item = String>) {
        self.labels.extend(labels);
    }
}
