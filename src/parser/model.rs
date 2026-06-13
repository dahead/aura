//! Strukturiertes Modell eines PKGBUILD, das aus dem Bash-AST extrahiert wird.
//!
//! Einige Felder/Methoden bilden bewusst die volle PKGBUILD-Struktur ab und
//! werden noch nicht von allen Regeln konsumiert — daher das modulweite
//! `allow(dead_code)`.
#![allow(dead_code)]

/// Aus dem AST extrahierte, für die Analyse relevante Struktur eines PKGBUILD.
#[derive(Debug, Default, Clone)]
pub struct PkgModel {
    /// Top-Level-Variablenzuweisungen (pkgname, source, *sums, …).
    pub assignments: Vec<Assignment>,
    /// Definierte Funktionen (prepare/build/check/package/pkgver/…).
    pub functions: Vec<Function>,
    /// Kommandos, die auf oberster Ebene stehen (laufen beim Sourcen — auffällig).
    pub toplevel_commands: Vec<Command>,
}

impl PkgModel {
    /// Liefert die erste Zuweisung mit dem gegebenen Variablennamen.
    pub fn assignment(&self, name: &str) -> Option<&Assignment> {
        self.assignments.iter().find(|a| a.name == name)
    }

    /// Iteriert über alle Kommandos (Top-Level und in Funktionen) zusammen mit
    /// dem Namen der umschließenden Funktion (`None` = Top-Level).
    pub fn all_commands(&self) -> impl Iterator<Item = (Option<&str>, &Command)> {
        let top = self.toplevel_commands.iter().map(|c| (None, c));
        let in_fns = self
            .functions
            .iter()
            .flat_map(|f| f.commands.iter().map(move |c| (Some(f.name.as_str()), c)));
        top.chain(in_fns)
    }
}

/// Eine Variablenzuweisung wie `pkgname=foo` oder `source=(...)`.
#[derive(Debug, Clone)]
pub struct Assignment {
    /// Variablenname.
    pub name: String,
    /// Werte: bei Arrays je Element ein Eintrag, bei Skalaren genau einer.
    pub values: Vec<String>,
    /// Ob es sich um eine Array-Zuweisung handelt.
    pub is_array: bool,
    /// 1-basierte Zeilennummer.
    pub line: usize,
}

/// Eine Funktionsdefinition mit ihren Kommandos und ihrem Rohtext.
#[derive(Debug, Clone)]
pub struct Function {
    /// Funktionsname (z.B. `build`, `package`).
    pub name: String,
    /// 1-basierte Zeilennummer der Definition.
    pub line: usize,
    /// Kommandos im Funktionsrumpf (rekursiv eingesammelt).
    pub commands: Vec<Command>,
    /// Roher Quelltext des Funktionsrumpfs (für heuristische Regeln).
    pub body_text: String,
}

/// Ein einzelnes Kommando (erstes Wort + Argumente).
#[derive(Debug, Clone)]
pub struct Command {
    /// Kommandoname (erstes Wort), z.B. `curl`, `sudo`.
    pub name: String,
    /// Argumentwörter (Quotes entfernt, soweit möglich).
    pub args: Vec<String>,
    /// 1-basierte Zeilennummer.
    pub line: usize,
    /// Roher Quelltext des Kommandos.
    pub text: String,
}

impl Command {
    /// Vollständiger Befehl als `name arg1 arg2 …` (aus name/args rekonstruiert).
    pub fn joined(&self) -> String {
        if self.args.is_empty() {
            self.name.clone()
        } else {
            format!("{} {}", self.name, self.args.join(" "))
        }
    }
}
