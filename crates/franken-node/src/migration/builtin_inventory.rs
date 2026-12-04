//! Static module requests for the one-command migration report. An extra
//! parser pass runs over the exact source bytes already read by dry-run
//! planning. Independent limits keep inventory work bounded for monorepos.

use super::module_specifiers;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_FILES: usize = 4096;
const MAX_BYTES: usize = 64 << 20;
const MAX_EXAMPLES: usize = 3;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinInventory {
    pub parsed_files: usize,
    pub unreadable_files: usize,
    pub unparsed_files: usize,
    pub budget_skipped_files: usize,
    /// Computed, undecodable or unknown node: requests in parsed files.
    pub unresolved_requests: usize,
    pub modules: BTreeMap<String, BuiltinUsage>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinUsage {
    pub source_files: usize,
    pub example_paths: Vec<String>,
}

#[derive(Default)]
pub(super) struct Scanner {
    pub report: BuiltinInventory,
    bytes: usize,
}

impl Scanner {
    pub fn observe(&mut self, path: &Path, relative: &str, source: Option<&str>) {
        let Some(source) = source else {
            self.report.unreadable_files += 1;
            return;
        };
        if self.report.parsed_files + self.report.unparsed_files >= MAX_FILES
            || source.len() > MAX_BYTES - self.bytes
        {
            self.report.budget_skipped_files += 1;
            return;
        }
        self.bytes += source.len();
        let deadline = Instant::now() + Duration::from_secs(2);
        match module_specifiers::builtin_requests(source, path, deadline) {
            Ok((modules, unresolved)) => {
                self.report.parsed_files += 1;
                self.report.unresolved_requests += unresolved;
                for module in modules {
                    let usage = self.report.modules.entry(module).or_default();
                    usage.source_files += 1;
                    if usage.example_paths.len() < MAX_EXAMPLES {
                        usage.example_paths.push(relative.to_owned());
                    }
                }
            }
            Err(_) => self.report.unparsed_files += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_files_using_each_builtin_and_reports_unresolved_requests() {
        let mut scanner = Scanner::default();
        scanner.observe(
            Path::new("a.ts"),
            "src/a.ts",
            Some(
                r#"
                import type {Stats} from 'fs';
                import {join} from 'path';
                export {basename} from 'node:path';
                const x=import('node:test');
                const y=require('test');
                const z=import(mod);
                const u=import('node:unknown');
                // require('crypto');
                const s="require('net')";
            "#,
            ),
        );
        for rel in ["b.cjs", "c.cjs", "d.cjs"] {
            scanner.observe(Path::new(rel), rel, Some(r#"require('p\x61th');"#));
        }
        scanner.observe(Path::new("bad.js"), "bad.js", Some("import 'os'; const =;"));
        scanner.observe(Path::new("unreadable.js"), "unreadable.js", None);
        let report = scanner.report;
        assert_eq!(report.parsed_files, 4);
        assert_eq!(report.unparsed_files, 1);
        assert_eq!(report.unreadable_files, 1);
        assert_eq!(report.unresolved_requests, 2);
        assert_eq!(report.modules.len(), 2);
        assert_eq!(report.modules["node:test"].source_files, 1);
        assert_eq!(report.modules["node:path"].source_files, 4);
        assert_eq!(
            report.modules["node:path"].example_paths,
            ["src/a.ts", "b.cjs", "c.cjs"]
        );
    }

    #[test]
    fn budget_skips_are_distinct_from_empty_or_unparseable_files() {
        let mut scanner = Scanner {
            bytes: MAX_BYTES - 3,
            ..Default::default()
        };
        scanner.observe(Path::new("a.js"), "a.js", Some("require('fs')"));
        scanner.observe(Path::new("b.js"), "b.js", Some("//"));
        scanner.report.unparsed_files = MAX_FILES - 1;
        scanner.observe(Path::new("c.js"), "c.js", Some(""));
        assert_eq!(scanner.report.parsed_files, 1);
        assert_eq!(scanner.report.budget_skipped_files, 2);
        assert!(scanner.report.modules.is_empty());
    }
}
