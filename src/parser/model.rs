//! Structured model of a PKGBUILD extracted from the Bash AST.
//!
//! Some fields/methods intentionally model the full PKGBUILD structure and are
//! not yet consumed by every rule — hence the module-wide `allow(dead_code)`.
#![allow(dead_code)]

/// Analysis-relevant structure of a PKGBUILD extracted from the AST.
#[derive(Debug, Default, Clone)]
pub struct PkgModel {
    /// Top-level variable assignments (pkgname, source, *sums, …).
    pub assignments: Vec<Assignment>,
    /// Defined functions (prepare/build/check/package/pkgver/…).
    pub functions: Vec<Function>,
    /// Commands at the top level (run when the file is sourced — noteworthy).
    pub toplevel_commands: Vec<Command>,
}

impl PkgModel {
    /// Returns the first assignment with the given variable name.
    pub fn assignment(&self, name: &str) -> Option<&Assignment> {
        self.assignments.iter().find(|a| a.name == name)
    }

    /// Iterates over all commands (top-level and inside functions) together with
    /// the name of the enclosing function (`None` = top-level).
    pub fn all_commands(&self) -> impl Iterator<Item = (Option<&str>, &Command)> {
        let top = self.toplevel_commands.iter().map(|c| (None, c));
        let in_fns = self
            .functions
            .iter()
            .flat_map(|f| f.commands.iter().map(move |c| (Some(f.name.as_str()), c)));
        top.chain(in_fns)
    }
}

/// A variable assignment such as `pkgname=foo` or `source=(...)`.
#[derive(Debug, Clone)]
pub struct Assignment {
    /// Variable name.
    pub name: String,
    /// Values: one entry per element for arrays, exactly one for scalars.
    pub values: Vec<String>,
    /// Whether this is an array assignment.
    pub is_array: bool,
    /// 1-based line number.
    pub line: usize,
}

/// A function definition with its commands and raw text.
#[derive(Debug, Clone)]
pub struct Function {
    /// Function name (e.g. `build`, `package`).
    pub name: String,
    /// 1-based line number of the definition.
    pub line: usize,
    /// Commands in the function body (collected recursively).
    pub commands: Vec<Command>,
    /// Raw source text of the function body (for heuristic rules).
    pub body_text: String,
}

/// A single command (first word + arguments).
#[derive(Debug, Clone)]
pub struct Command {
    /// Command name (first word), e.g. `curl`, `sudo`.
    pub name: String,
    /// Argument words (quotes removed where possible).
    pub args: Vec<String>,
    /// 1-based line number.
    pub line: usize,
    /// Raw source text of the command.
    pub text: String,
}

impl Command {
    /// Full command as `name arg1 arg2 …` (reconstructed from name/args).
    pub fn joined(&self) -> String {
        if self.args.is_empty() {
            self.name.clone()
        } else {
            format!("{} {}", self.name, self.args.join(" "))
        }
    }
}
