//! Bash parsing of a PKGBUILD via tree-sitter and extraction into a [`PkgModel`].

mod model;

pub use model::{Assignment, Command, Function, PkgModel};

use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

/// Parses the PKGBUILD source and extracts the structured model.
///
/// Tree-sitter is error-tolerant: even with syntax errors it returns a
/// (partial) tree, so we extract as much as possible.
pub fn parse(source: &str) -> Result<PkgModel> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .context("failed to load the Bash grammar")?;
    let tree = parser
        .parse(source, None)
        .context("failed to parse the PKGBUILD")?;

    let src = source.as_bytes();
    let root = tree.root_node();

    let mut model = PkgModel::default();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "variable_assignment" => {
                if let Some(a) = extract_assignment(child, src) {
                    model.assignments.push(a);
                }
            }
            "function_definition" => {
                if let Some(f) = extract_function(child, src) {
                    model.functions.push(f);
                }
            }
            // Scan everything else at the top level for commands (top-level
            // commands already run when the PKGBUILD is sourced).
            _ => collect_commands(child, src, &mut model.toplevel_commands),
        }
    }

    Ok(model)
}

/// 1-based start line of a node.
fn line_of(node: Node) -> usize {
    node.start_position().row + 1
}

/// Source text of a node.
fn text_of<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

/// Removes surrounding single/double quotes.
fn unquote(s: &str) -> String {
    let t = s.trim();
    let bytes = t.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn extract_assignment(node: Node, src: &[u8]) -> Option<Assignment> {
    let name_node = node.child_by_field_name("name")?;
    let name = text_of(name_node, src).to_string();
    let line = line_of(node);

    let value = node.child_by_field_name("value");
    let (values, is_array) = match value {
        Some(v) if v.kind() == "array" => {
            let mut elems = Vec::new();
            let mut c = v.walk();
            for el in v.named_children(&mut c) {
                elems.push(unquote(text_of(el, src)));
            }
            (elems, true)
        }
        Some(v) => (vec![unquote(text_of(v, src))], false),
        None => (Vec::new(), false),
    };

    Some(Assignment {
        name,
        values,
        is_array,
        line,
    })
}

fn extract_function(node: Node, src: &[u8]) -> Option<Function> {
    let name_node = node.child_by_field_name("name")?;
    let name = text_of(name_node, src).to_string();
    let line = line_of(node);

    let body_text = node
        .child_by_field_name("body")
        .map(|b| text_of(b, src).to_string())
        .unwrap_or_default();

    let mut commands = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        collect_commands(body, src, &mut commands);
    }

    Some(Function {
        name,
        line,
        commands,
        body_text,
    })
}

/// Recursively collects all `command` nodes below `node`.
fn collect_commands(node: Node, src: &[u8], out: &mut Vec<Command>) {
    if node.kind() == "command"
        && let Some(cmd) = extract_command(node, src)
    {
        out.push(cmd);
    }
    // Keep descending to also capture commands inside `$(...)` substitutions and
    // nested blocks.
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_commands(child, src, out);
    }
}

fn extract_command(node: Node, src: &[u8]) -> Option<Command> {
    let name_node = node.child_by_field_name("name")?;
    let name = unquote(text_of(name_node, src));
    let line = line_of(node);
    let text = text_of(node, src).to_string();

    let mut args = Vec::new();
    let mut cursor = node.walk();
    for arg in node.children_by_field_name("argument", &mut cursor) {
        args.push(unquote(text_of(arg, src)));
    }

    Some(Command {
        name,
        args,
        line,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
pkgname=foo
pkgver=1.2.3
source=("https://example.com/foo.tar.gz" "local.patch")
sha256sums=('SKIP' 'abc')

build() {
  cd "$srcdir"
  make
}

package() {
  sudo install -Dm755 foo "$pkgdir/usr/bin/foo"
}
"#;

    #[test]
    fn extracts_scalar_and_array_assignments() {
        let m = parse(SAMPLE).unwrap();
        let pkgname = m.assignment("pkgname").unwrap();
        assert_eq!(pkgname.values, vec!["foo"]);
        assert!(!pkgname.is_array);

        let source = m.assignment("source").unwrap();
        assert!(source.is_array);
        assert_eq!(source.values.len(), 2);
        assert_eq!(source.values[0], "https://example.com/foo.tar.gz");
    }

    #[test]
    fn extracts_functions_and_commands() {
        let m = parse(SAMPLE).unwrap();
        let names: Vec<_> = m.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"build"));
        assert!(names.contains(&"package"));

        let pkg = m.functions.iter().find(|f| f.name == "package").unwrap();
        assert!(pkg.commands.iter().any(|c| c.name == "sudo"));
    }
}
