//! Resolve a capsule entry solely from its authenticated physical observations.
use super::*;

#[derive(Clone, Copy)]
enum Observation<'a> {
    Missing,
    Directory(&'a str),
    Metadata,
    File(&'a str, &'a [u8]),
}

struct Inputs<'a> {
    entries: BTreeMap<&'a str, (&'a Content, &'a [u8])>,
}

pub(super) struct Selection<'a> {
    pub(super) physical: &'a str,
    pub(super) source: &'a [u8],
    pub(super) directory_operand: bool,
}

impl<'a> Inputs<'a> {
    fn new(frame: &'a VerifiedFrame<'_>) -> Self {
        let mut entries = BTreeMap::new();
        let mut offset = 0;
        // verify_frame already bounded and authenticated every range.
        for input in &frame.header.inputs {
            let length = match input.content {
                Content::File { bytes, .. } => bytes,
                _ => 0,
            };
            let end = offset + length;
            entries.insert(
                input.path.as_str(),
                (&input.content, &frame.payload[offset..end]),
            );
            offset = end;
        }
        Self { entries }
    }

    fn lookup(&self, path: &str) -> Result<Observation<'a>> {
        if !path.is_empty() && !valid_path(path) {
            return Err(invalid(FIELD, "source capsule file path is not canonical"));
        }
        let mut pending: VecDeque<_> = path.split('/').collect();
        let mut resolved = Vec::new();
        let mut current = Observation::Directory("");
        let mut links = 0;
        while let Some(part) = pending.pop_front() {
            if !matches!(current, Observation::Directory(_)) {
                // A recorded missing or non-directory ancestor proves that its
                // child cannot exist. An omitted observation proves nothing.
                return Ok(Observation::Missing);
            }
            match part {
                "" | "." => continue,
                ".." => {
                    if resolved.pop().is_none() {
                        return Err(invalid(FIELD, "source capsule entry escapes its root"));
                    }
                }
                _ => resolved.push(part),
            }
            let candidate = resolved.join("/");
            let (&recorded, &(content, source)) = self
                .entries
                .get_key_value(candidate.as_str())
                .ok_or_else(|| invalid(FIELD, "source capsule entry observation is missing"))?;
            current = match content {
                Content::Missing => Observation::Missing,
                Content::FileMetadata => Observation::Metadata,
                Content::Directory => Observation::Directory(recorded),
                Content::File { .. } => Observation::File(recorded, source),
                Content::Symlink { target, .. } => {
                    links += 1;
                    if links > MAX_LINK_HOPS {
                        return Err(invalid(
                            FIELD,
                            "source capsule entry exceeds its link bound",
                        ));
                    }
                    resolved.pop();
                    let components = target.split('/');
                    if resolved.len() + components.clone().count() + pending.len() > MAX_PATH_DEPTH
                        || candidate.len()
                            + target.len()
                            + pending.iter().map(|part| part.len() + 1).sum::<usize>()
                            > MAX_PATH_BYTES
                    {
                        return Err(invalid(
                            FIELD,
                            "source capsule entry exceeds its path bound",
                        ));
                    }
                    for component in components.rev() {
                        pending.push_front(component);
                    }
                    // Resolve the link relative to its physical parent.
                    current
                }
            };
        }
        Ok(current)
    }

    fn candidate(&self, path: &str) -> Result<Option<(&'a str, &'a [u8])>> {
        match self.lookup(path)? {
            Observation::File(path, source) => Ok(Some((path, source))),
            Observation::Missing | Observation::Directory(_) => Ok(None),
            Observation::Metadata => {
                Err(invalid(FIELD, "selected capsule entry lacks source bytes"))
            }
        }
    }

    fn directory_file(&self, directory: &str) -> Result<(&'a str, &'a [u8])> {
        let join = |name: &str| {
            if directory.is_empty() {
                name.to_owned()
            } else {
                format!("{directory}/{name}")
            }
        };
        let manifest = join("package.json");
        let mut candidates = Vec::new();
        if matches!(
            self.entries.get(manifest.as_str()),
            Some((Content::Symlink { .. }, _))
        ) {
            return Err(invalid(FIELD, "directory entry manifest is a symlink"));
        }
        match self.lookup(&manifest)? {
            Observation::Missing => {}
            Observation::File(_, source) => {
                let value = crate::incident_bundle::decode_evidence_json_with_limit(
                    source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source),
                    MAX_MANIFEST_BYTES,
                )
                .map_err(|_| invalid(FIELD, "invalid captured package manifest"))?;
                validate_manifest_bounds(&value)?;
                let package = value
                    .as_object()
                    .ok_or_else(|| invalid(FIELD, "invalid captured package manifest"))?;
                if ["name", "main", "type"].iter().any(|key| {
                    package
                        .get(*key)
                        .is_some_and(|value| !value.is_null() && !value.is_string())
                }) {
                    return Err(invalid(FIELD, "invalid captured package manifest field"));
                }
                if let Some(main) = package
                    .get("main")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    if main.starts_with('/')
                        || main.contains(['\\', ':'])
                        || main.chars().any(char::is_control)
                        || main.split('/').any(|s| s == "..")
                    {
                        return Err(invalid(
                            FIELD,
                            "directory entry main is outside its package",
                        ));
                    }
                    let main = main
                        .split('/')
                        .filter(|part| !matches!(*part, "" | "."))
                        .collect::<Vec<_>>()
                        .join("/");
                    if main.is_empty() || !valid_path(&main) || operator_control_path(&main) {
                        return Err(invalid(
                            FIELD,
                            "directory entry main is not a contained file operand",
                        ));
                    }
                    let base = join(&main);
                    candidates.push(base.clone());
                    for ext in [".js", ".json", ".node"] {
                        candidates.push(format!("{base}{ext}"));
                    }
                    for ext in [".js", ".json", ".node"] {
                        candidates.push(format!("{base}/index{ext}"));
                    }
                }
            }
            _ => {
                return Err(invalid(
                    FIELD,
                    "directory entry manifest is not a captured file",
                ));
            }
        }
        for ext in [".js", ".json", ".node"] {
            candidates.push(join(&format!("index{ext}")));
        }
        for candidate in candidates {
            if let Some((physical, source)) = self.candidate(&candidate)? {
                if !directory.is_empty()
                    && !physical
                        .strip_prefix(directory)
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    return Err(invalid(
                        FIELD,
                        "directory entry escapes its selected package",
                    ));
                }
                return Ok((physical, source));
            }
        }
        Err(invalid(
            FIELD,
            "source capsule has no selected directory entry",
        ))
    }
}

fn operator_control_path(path: &str) -> bool {
    path.split('/').any(|part| {
        part.eq_ignore_ascii_case(".franken-node") || part.eq_ignore_ascii_case("franken_node.toml")
    })
}

fn validate_manifest_bounds(value: &Value) -> Result<()> {
    let mut pending = vec![(value, 0)];
    let mut count = 0;
    while let Some((item, depth)) = pending.pop() {
        count += 1;
        if count > 65_536 || depth > 64 {
            return Err(invalid(
                FIELD,
                "directory entry manifest exceeds its structure bounds",
            ));
        }
        match item {
            Value::Array(values) if values.len() <= 4096 => {
                pending.extend(values.iter().map(|child| (child, depth + 1)));
            }
            Value::Object(values) if values.len() <= 4096 => {
                pending.extend(values.values().map(|child| (child, depth + 1)));
            }
            Value::Array(_) | Value::Object(_) => {
                return Err(invalid(
                    FIELD,
                    "directory entry manifest exceeds its member bound",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

impl VerifiedFrame<'_> {
    pub(super) fn selected_entry(&self) -> Result<Selection<'_>> {
        let inputs = Inputs::new(self);
        let operand = &self.header.entrypoint;
        let exact = if operand == "." { "" } else { operand };
        let (physical, source, directory_operand) = match inputs.lookup(exact)? {
            Observation::File(path, source) => (path, source, false),
            Observation::Directory(directory) => {
                // Keep byte-only inspection of historical file captures intact.
                // A directory launch cannot use or traverse operator controls.
                if operator_control_path(operand)
                    || self.header.inputs.iter().any(|input| {
                        operator_control_path(&input.path)
                            || matches!(&input.content,
                        Content::Symlink { target, .. } if operator_control_path(target))
                    })
                {
                    return Err(invalid(
                        FIELD,
                        "directory entry references reserved operator state",
                    ));
                }
                let sibling = if exact.is_empty() {
                    None
                } else {
                    inputs.candidate(&format!("{exact}.js"))?
                };
                let (path, source) = match sibling {
                    Some(file) => file,
                    None => inputs.directory_file(directory)?,
                };
                (path, source, true)
            }
            _ => {
                return Err(invalid(
                    FIELD,
                    "source capsule entry is not a captured file",
                ));
            }
        };
        Ok(Selection {
            physical,
            source,
            directory_operand,
        })
    }

    pub(super) fn recorded_file(&self, path: &str) -> Result<(&str, &[u8])> {
        Inputs::new(self)
            .candidate(path)?
            .ok_or_else(|| invalid(FIELD, "source capsule entry is not a captured file"))
    }

    pub(super) fn matches_admitted_entry(&self, signed: &str) -> Result<bool> {
        let operand = self.header.entrypoint.as_str();
        if operand != "." && signed == operand {
            // File-only pre-entry forensic records historically need no entry
            // bytes. Preserve that check unless a directory is actually proved.
            if !matches!(
                Inputs::new(self).lookup(operand),
                Ok(Observation::Directory(_))
            ) {
                return Ok(true);
            }
        }
        let entry = self.selected_entry()?;
        Ok(entry.directory_operand && signed == entry.physical)
    }
}
