use crate::{Diagnostic, manifest::Rule};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::{OsStr, OsString},
    fs,
    path::Path,
};

const MAX_ENTRIES: usize = 1024;

pub struct Inventory {
    expected: BTreeSet<OsString>,
}

impl Inventory {
    pub fn new(plan: &[Rule], companions: &[String]) -> Result<Self, String> {
        let mut names = HashMap::new();
        let mut expected = BTreeSet::new();
        for asset in plan.iter().map(|rule| rule.asset.as_str()) {
            if names
                .insert(asset.to_ascii_lowercase(), asset)
                .is_some_and(|prior| prior != asset)
            {
                return Err("strict inventory requires consistent asset name casing".into());
            }
            expected.insert(asset.into());
        }
        for companion in companions {
            if names
                .insert(companion.to_ascii_lowercase(), companion)
                .is_some()
            {
                return Err(format!("duplicate inventory name: {companion:?}"));
            }
            expected.insert(companion.into());
        }
        Ok(Self { expected })
    }

    pub fn check(&self, root: &Path) -> InventoryReport {
        let mut report = InventoryReport {
            expected: self.expected.len(),
            errors: Vec::new(),
        };
        let listed = (|| -> Result<_, Diagnostic> {
            let fail = |error: std::io::Error| {
                Diagnostic::new(
                    "inventory_unreadable",
                    format!("Could not inspect asset directory: {:?}", error.kind()),
                )
            };
            let mut listed = BTreeMap::new();
            for (i, entry) in fs::read_dir(root).map_err(fail)?.enumerate() {
                if i == MAX_ENTRIES {
                    return Err(Diagnostic::new(
                        "inventory_limit_exceeded",
                        format!("Asset directory contains more than {MAX_ENTRIES} entries"),
                    ));
                }
                let entry = entry.map_err(fail)?;
                let name = entry.file_name();
                let regular =
                    self.expected.contains(&name) && entry.file_type().map_err(fail)?.is_file();
                listed.insert(name, regular);
            }
            Ok(listed)
        })();
        match listed {
            Err(error) => report.errors.push((None, error)),
            Ok(listed) => {
                for (name, regular) in &listed {
                    if !self.expected.contains(name) {
                        report.error(name, "unlisted_entry", "Entry is not declared");
                    } else if !regular {
                        report.error(
                            name,
                            "nonregular_entry",
                            "Declared entry is not a regular file",
                        );
                    }
                }
                for name in self.expected.iter().filter(|n| !listed.contains_key(*n)) {
                    report.error(name, "missing_entry", "Declared entry is missing");
                }
            }
        }
        report
    }
}

pub struct InventoryReport {
    expected: usize,
    pub errors: Vec<(Option<OsString>, Diagnostic)>,
}

impl InventoryReport {
    fn error(&mut self, name: &OsStr, code: &'static str, message: &'static str) {
        self.errors
            .push((Some(name.into()), Diagnostic::new(code, message)));
    }

    pub fn passed(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn json(&self) -> Value {
        json!({
            "status": if self.passed() { "pass" } else { "fail" },
            "expected": self.expected,
            "errors": self.errors.iter().map(|(name, error)| {
                let mut value = error.json();
                value["name"] = json!(name.as_deref().map(|name| name.to_string_lossy()));
                value
            }).collect::<Vec<_>>(),
        })
    }
}
