//! Literal package-script words shared by rewrite planning and native smoke.
//! This parser never starts a shell or performs expansion.

use std::path::{Component, Path};

pub(super) const MAX_SCRIPT_TOKENS: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PackageScriptRuntime {
    Node,
    Bun,
    FrankenNode,
}

impl PackageScriptRuntime {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Bun => "bun",
            Self::FrankenNode => "franken-node",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PackageScriptShellTokenKind {
    Word,
    AndIf,
    OrIf,
    Sequence,
    Pipe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PackageScriptShellToken {
    pub(super) kind: PackageScriptShellTokenKind,
    pub(super) raw: String,
    pub(super) unquoted: String,
    pub(super) expands: bool,
    pub(super) start: usize,
    pub(super) end: usize,
}

pub(super) fn package_script_runtime_from_word(word: &str) -> Option<PackageScriptRuntime> {
    match word {
        "node" | "node.exe" => Some(PackageScriptRuntime::Node),
        "bun" | "bun.exe" => Some(PackageScriptRuntime::Bun),
        "franken-node" | "franken-node.exe" => Some(PackageScriptRuntime::FrankenNode),
        _ => None,
    }
}

pub(super) fn explicit_directory(operand: &str) -> bool {
    let path = Path::new(operand);
    !operand.is_empty()
        && !operand.starts_with('-')
        && !operand.contains(['\\', '\0'])
        && (operand == "." || operand.ends_with('/') || operand.ends_with("/."))
        && path
            .components()
            .all(|part| matches!(part, Component::CurDir | Component::Normal(_)))
}

pub(super) fn is_script_operand(operand: &str, runtime: PackageScriptRuntime) -> bool {
    if explicit_directory(operand) {
        return runtime != PackageScriptRuntime::Bun;
    }
    let path = Path::new(operand);
    let declaration = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        });
    !declaration
        && path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| {
                matches!(
                    extension.to_ascii_lowercase().as_str(),
                    "js" | "cjs" | "mjs" | "jsx" | "ts" | "tsx" | "mts" | "cts"
                )
            })
}

pub(super) fn parse_migration_smoke_invocation(
    command: &str,
) -> Result<(String, Vec<String>), String> {
    let tokens = tokenize_package_script_command(command)
        .ok_or_else(|| "unsupported shell syntax or token limit".to_owned())?;
    if tokens.is_empty()
        || tokens
            .iter()
            .any(|token| token.kind != PackageScriptShellTokenKind::Word)
    {
        return Err(
            "smoke requires one direct runtime command without shell control operators".into(),
        );
    }
    parse_migration_smoke_words(&tokens)
}

pub(super) fn parse_migration_smoke_words(
    tokens: &[PackageScriptShellToken],
) -> Result<(String, Vec<String>), String> {
    if tokens.is_empty()
        || tokens.iter().any(|token| {
            token.kind != PackageScriptShellTokenKind::Word
                || token.expands
                || token.unquoted.contains('\0')
        })
    {
        return Err("smoke arguments must be literal words without expansion or null bytes".into());
    }
    let runtime = package_script_runtime_from_word(&tokens[0].unquoted).ok_or_else(|| {
        "environment assignments, shell commands and package-executor wrappers require explicit migration tests".to_owned()
    })?;
    let mut index = 1;
    let mut output_option = None;
    if runtime == PackageScriptRuntime::FrankenNode {
        if !tokens
            .get(index)
            .is_some_and(|token| token.unquoted == "run")
        {
            return Err("native smoke requires the franken-node run subcommand".into());
        }
        index += 1;
        while let Some(token) = tokens.get(index)
            && matches!(token.unquoted.as_str(), "--console-only" | "--json")
        {
            if output_option.replace(token.unquoted.as_str()).is_some() {
                return Err("native output options are duplicated or conflict".into());
            }
            index += 1;
        }
    } else if tokens
        .get(index)
        .is_some_and(|token| token.unquoted == "--")
    {
        index += 1;
    }
    let entry = tokens
        .get(index)
        .ok_or_else(|| "runtime command has no application entrypoint".to_owned())?;
    if entry.unquoted.starts_with('-')
        || !is_script_operand(&entry.unquoted, runtime)
        || Path::new(&entry.unquoted).is_absolute()
        || entry.unquoted.contains('\\')
        || entry.unquoted.split('/').any(|part| part == "..")
    {
        return Err("entrypoint must be a static project-relative runnable source; loader and runtime options require explicit migration tests".into());
    }
    index += 1;
    if runtime == PackageScriptRuntime::Bun
        && tokens
            .get(index)
            .is_some_and(|token| token.unquoted == "--")
    {
        index += 1;
    } else if runtime == PackageScriptRuntime::FrankenNode {
        while let Some(token) = tokens.get(index) {
            if token.unquoted == "--" {
                index += 1;
                break;
            }
            if !matches!(token.unquoted.as_str(), "--console-only" | "--json") {
                return Err("native runtime options cannot be discarded; guest arguments require the explicit -- separator".into());
            }
            if output_option.replace(token.unquoted.as_str()).is_some() {
                return Err("native output options are duplicated or conflict".into());
            }
            index += 1;
        }
    }
    Ok((
        entry.unquoted.clone(),
        tokens[index..]
            .iter()
            .map(|token| token.unquoted.clone())
            .collect(),
    ))
}

pub(super) fn tokenize_package_script_command(
    command: &str,
) -> Option<Vec<PackageScriptShellToken>> {
    let mut tokens = Vec::new();
    let mut index = 0_usize;
    while index < command.len() {
        let current = command[index..].chars().next()?;
        if matches!(current, ' ' | '\t') {
            index = index.saturating_add(current.len_utf8());
            continue;
        }
        if current.is_whitespace() || tokens.len() == MAX_SCRIPT_TOKENS {
            return None;
        }
        if let Some((kind, width)) = package_script_control_token(command, index) {
            let end = index.saturating_add(width);
            let raw = command.get(index..end)?.to_string();
            tokens.push(PackageScriptShellToken {
                kind,
                unquoted: raw.clone(),
                raw,
                expands: false,
                start: index,
                end,
            });
            index = end;
            continue;
        }
        let start = index;
        let mut unquoted = String::new();
        let mut quote = None;
        let mut expands = false;
        while index < command.len() {
            let ch = command[index..].chars().next()?;
            if quote.is_none()
                && (ch.is_whitespace() || package_script_control_token(command, index).is_some())
            {
                break;
            }
            if quote.is_none()
                && (matches!(ch, '<' | '>' | '&' | '(' | ')') || (ch == '#' && index == start))
            {
                return None;
            }
            if matches!(quote, None | Some('"')) {
                if ch == '`' || (ch == '$' && command[index..].starts_with("$(")) {
                    return None;
                }
                if ch == '$' {
                    expands = true;
                }
            }
            if quote.is_none() && matches!(ch, '*' | '?' | '[' | '{' | '}' | '~') {
                expands = true;
            }
            match quote {
                None => match ch {
                    '\'' | '"' => {
                        quote = Some(ch);
                        index = index.saturating_add(ch.len_utf8());
                    }
                    '\\' => {
                        index = index.saturating_add(ch.len_utf8());
                        let escaped = command[index..].chars().next()?;
                        if escaped != '\n' {
                            unquoted.push(escaped);
                        }
                        index = index.saturating_add(escaped.len_utf8());
                    }
                    _ => {
                        unquoted.push(ch);
                        index = index.saturating_add(ch.len_utf8());
                    }
                },
                Some(active_quote) if ch == active_quote => {
                    quote = None;
                    index = index.saturating_add(ch.len_utf8());
                }
                Some('"') if ch == '\\' => {
                    index = index.saturating_add(ch.len_utf8());
                    let escaped = command[index..].chars().next()?;
                    if !matches!(escaped, '$' | '`' | '"' | '\\' | '\n') {
                        unquoted.push('\\');
                    }
                    if escaped != '\n' {
                        unquoted.push(escaped);
                    }
                    index = index.saturating_add(escaped.len_utf8());
                }
                Some(_) => {
                    unquoted.push(ch);
                    index = index.saturating_add(ch.len_utf8());
                }
            }
        }
        if quote.is_some() || start == index {
            return None;
        }
        let raw = command.get(start..index)?.to_string();
        tokens.push(PackageScriptShellToken {
            kind: PackageScriptShellTokenKind::Word,
            raw,
            unquoted,
            expands,
            start,
            end: index,
        });
    }
    Some(tokens)
}

fn package_script_control_token(
    command: &str,
    index: usize,
) -> Option<(PackageScriptShellTokenKind, usize)> {
    let rest = command.get(index..)?;
    if rest.starts_with("&&") {
        Some((PackageScriptShellTokenKind::AndIf, 2))
    } else if rest.starts_with("||") {
        Some((PackageScriptShellTokenKind::OrIf, 2))
    } else if rest.starts_with(';') {
        Some((PackageScriptShellTokenKind::Sequence, 1))
    } else if rest.starts_with('|') {
        Some((PackageScriptShellTokenKind::Pipe, 1))
    } else {
        None
    }
}
