// SPDX-License-Identifier: AGPL-3.0-only

//! Safe, total, bounded conditional expression DSL (`if` / `when`) for jobs and steps.
//!
//! Supported grammar (bounded by [`MAX_EXPR_BYTES`], [`MAX_EXPR_AST_DEPTH`], and `MAX_TOKENS = 256`):
//!
//! - Boolean literals: `true`, `false`
//! - String literals: `'...'` or `"..."` (supports `\\`, `\'`, `\"`)
//! - Built-in status predicates: `success()`, `failure()`, `always()`, `cancelled()`
//! - Scoped references:
//!   - `needs.<job_id>.result` (evaluates to `"passed"`, `"failed"`, `"skipped"`, `"cancelled"`, or `""`)
//!   - `needs.<job_id>.outputs.<key>`
//!   - `env.<KEY>`
//!   - `vars.<KEY>`
//!   - `matrix.<KEY>`
//!   - `event.<KEY>`
//! - Operators (lowest to highest precedence): `||`, `&&`, `!`, `==`, `!=`, parentheses `(...)`
//!
//! # Limit Semantics
//!
//! - [`MAX_EXPR_BYTES`] (`1,024`) bounds raw UTF-8 source length before lexing.
//! - [`MAX_EXPR_AST_DEPTH`] (`16`) bounds **structural nesting depth** — parenthesized groups
//!   `(...)`, unary negation `!`, and nested right-hand operands — rather than the length of
//!   flat left-associative `||` / `&&` chains.
//! - `MAX_TOKENS` (`256`) bounds the total token count, including flat `||` / `&&` chains
//!   (so workflows with 17+ flat clauses remain valid while parsing stays strictly bounded).

use std::collections::BTreeMap;

use kat0_pipeline_protocol::{
    limits::{MAX_EXPR_AST_DEPTH, MAX_EXPR_BYTES},
    model::Status,
};

use crate::EngineError;

/// Maximum token count accepted by the conditional expression lexer.
///
/// While [`MAX_EXPR_AST_DEPTH`] caps recursive nesting (`(...)`, `!`), `MAX_TOKENS` caps flat
/// left-associative `||` and `&&` chains so valid multi-clause workflows stay bounded without
/// rejecting long flat conjunctions/disjunctions.
const MAX_TOKENS: usize = 256;

/// Evaluation context passed to [`Condition::evaluate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvalContext {
    /// Terminal statuses of upstream dependency jobs (`needs.<id>.result`).
    pub dependency_results: BTreeMap<String, Status>,
    /// Redacted outputs published by upstream dependency jobs (`needs.<id>.outputs.<key>`).
    pub dependency_outputs: BTreeMap<String, BTreeMap<String, String>>,
    /// Environment values exposed to conditional expressions (`env.<KEY>`).
    pub env: BTreeMap<String, String>,
    /// Workflow-scoped variables (`vars.<KEY>`).
    pub vars: BTreeMap<String, String>,
    /// Matrix axis values for jobs expanded from a matrix (`matrix.<KEY>`).
    pub matrix: BTreeMap<String, String>,
    /// Event context fields exposed via `event.<KEY>` (supplied via `--event`, `--event-file`, or `watch`).
    pub event: BTreeMap<String, String>,
    /// Whether the pipeline run has been cancelled.
    pub run_cancelled: bool,
    /// Whether any earlier job in the run has failed.
    pub any_prior_failed: bool,
}

/// Parsed, validated conditional expression AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    source: String,
    expr: Expr,
}

impl Condition {
    /// Built-in default condition (`success()`).
    pub fn success() -> Self {
        Self {
            source: "success()".to_owned(),
            expr: Expr::Call(BuiltinFn::Success),
        }
    }

    /// Built-in condition that runs even when dependencies fail or cancellation occurs (`always()`).
    pub fn always() -> Self {
        Self {
            source: "always()".to_owned(),
            expr: Expr::Call(BuiltinFn::Always),
        }
    }

    /// Built-in condition that runs only when an upstream dependency or prior job failed (`failure()`).
    pub fn failure() -> Self {
        Self {
            source: "failure()".to_owned(),
            expr: Expr::Call(BuiltinFn::Failure),
        }
    }

    /// Built-in condition that runs only when the run or a dependency was cancelled (`cancelled()`).
    pub fn cancelled() -> Self {
        Self {
            source: "cancelled()".to_owned(),
            expr: Expr::Call(BuiltinFn::Cancelled),
        }
    }

    /// Parses and validates a conditional expression string within protocol limits.
    pub fn parse(input: &str) -> Result<Self, EngineError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(EngineError::new("Conditional expression cannot be empty"));
        }
        if trimmed.len() > MAX_EXPR_BYTES {
            return Err(EngineError::new(format!(
                "Conditional expression exceeds maximum of {MAX_EXPR_BYTES} bytes"
            )));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(EngineError::new(
                "Conditional expression cannot contain control characters",
            ));
        }
        let tokens = tokenize(trimmed)?;
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
        };
        let expr = parser.parse_or(0)?;
        if let Some(trailing) = tokens.get(parser.pos) {
            return Err(EngineError::new(format!(
                "Unexpected trailing token in condition: {trailing:?}"
            )));
        }
        Ok(Self {
            source: trimmed.to_owned(),
            expr,
        })
    }

    /// Returns the normalized source text of this condition.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns `true` when this condition explicitly invokes `always()` or `cancelled()` so the
    /// scheduler knows it may still execute during fail-fast or cancellation cleanup.
    pub fn runs_on_abort(&self) -> bool {
        expr_mentions_abort(&self.expr)
    }

    /// Returns `true` when this condition is strictly the default `success()` predicate.
    pub fn is_default_success(&self) -> bool {
        self.expr == Expr::Call(BuiltinFn::Success)
    }

    /// Evaluates the condition against `ctx`. Evaluation is total and never panics.
    pub fn evaluate(&self, ctx: &EvalContext) -> bool {
        eval_value(&self.expr, ctx).is_truthy()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuiltinFn {
    Success,
    Failure,
    Always,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PathRef {
    NeedsResult { job_id: String },
    NeedsOutput { job_id: String, key: String },
    Env(String),
    Var(String),
    Matrix(String),
    Event(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Bool(bool),
    Str(String),
    Call(BuiltinFn),
    Ref(PathRef),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Bool(bool),
    Str(String),
}

impl Value {
    fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(flag) => *flag,
            Self::Str(text) => !text.is_empty(),
        }
    }

    fn equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Str(left), Self::Str(right)) => left == right,
            (Self::Bool(flag), Self::Str(text)) | (Self::Str(text), Self::Bool(flag)) => {
                (*flag && text.eq_ignore_ascii_case("true"))
                    || (!*flag && text.eq_ignore_ascii_case("false"))
            }
        }
    }
}

fn expr_mentions_abort(expr: &Expr) -> bool {
    match expr {
        Expr::Call(BuiltinFn::Always | BuiltinFn::Cancelled | BuiltinFn::Failure) => true,
        Expr::Not(inner) => expr_mentions_abort(inner),
        Expr::And(left, right)
        | Expr::Or(left, right)
        | Expr::Eq(left, right)
        | Expr::Ne(left, right) => expr_mentions_abort(left) || expr_mentions_abort(right),
        Expr::Bool(_) | Expr::Str(_) | Expr::Call(BuiltinFn::Success) | Expr::Ref(_) => false,
    }
}

fn eval_value(expr: &Expr, ctx: &EvalContext) -> Value {
    match expr {
        Expr::Bool(flag) => Value::Bool(*flag),
        Expr::Str(text) => Value::Str(text.clone()),
        Expr::Call(BuiltinFn::Always) => Value::Bool(true),
        Expr::Call(BuiltinFn::Cancelled) => Value::Bool(
            ctx.run_cancelled
                || ctx
                    .dependency_results
                    .values()
                    .any(|&status| status == Status::Cancelled),
        ),
        Expr::Call(BuiltinFn::Success) => Value::Bool(
            !ctx.run_cancelled
                && ctx
                    .dependency_results
                    .values()
                    .all(|&status| status == Status::Passed),
        ),
        Expr::Call(BuiltinFn::Failure) => {
            let dep_failed = ctx
                .dependency_results
                .values()
                .any(|&status| status == Status::Failed);
            let failed = if ctx.dependency_results.is_empty() {
                ctx.any_prior_failed
            } else {
                dep_failed
            };
            Value::Bool(!ctx.run_cancelled && failed)
        }
        Expr::Ref(path) => match path {
            PathRef::NeedsResult { job_id } => {
                let text = ctx
                    .dependency_results
                    .get(job_id)
                    .map(|status| status_name(*status))
                    .unwrap_or_default();
                Value::Str(text.to_owned())
            }
            PathRef::NeedsOutput { job_id, key } => {
                let text = ctx
                    .dependency_outputs
                    .get(job_id)
                    .and_then(|outputs| outputs.get(key))
                    .cloned()
                    .unwrap_or_default();
                Value::Str(text)
            }
            PathRef::Env(key) => Value::Str(ctx.env.get(key).cloned().unwrap_or_default()),
            PathRef::Var(key) => Value::Str(ctx.vars.get(key).cloned().unwrap_or_default()),
            PathRef::Matrix(key) => Value::Str(ctx.matrix.get(key).cloned().unwrap_or_default()),
            PathRef::Event(key) => Value::Str(ctx.event.get(key).cloned().unwrap_or_default()),
        },
        Expr::Not(inner) => Value::Bool(!eval_value(inner, ctx).is_truthy()),
        Expr::And(left, right) => {
            Value::Bool(eval_value(left, ctx).is_truthy() && eval_value(right, ctx).is_truthy())
        }
        Expr::Or(left, right) => {
            Value::Bool(eval_value(left, ctx).is_truthy() || eval_value(right, ctx).is_truthy())
        }
        Expr::Eq(left, right) => Value::Bool(eval_value(left, ctx).equals(&eval_value(right, ctx))),
        Expr::Ne(left, right) => {
            Value::Bool(!eval_value(left, ctx).equals(&eval_value(right, ctx)))
        }
    }
}

fn status_name(status: Status) -> &'static str {
    match status {
        Status::Pending => "pending",
        Status::Running => "running",
        Status::Passed => "passed",
        Status::Failed => "failed",
        Status::Skipped => "skipped",
        Status::Cancelled => "cancelled",
        _ => "unknown",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    Dot,
    Bang,
    AndAnd,
    OrOr,
    EqEq,
    BangEq,
    Ident(String),
    Str(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, EngineError> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;

    while let Some(&byte) = bytes.get(index) {
        if tokens.len() >= MAX_TOKENS {
            return Err(EngineError::new(format!(
                "Conditional expression exceeds maximum of {MAX_TOKENS} tokens"
            )));
        }
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        match byte {
            b'(' => {
                tokens.push(Token::LParen);
                index += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                index += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                index += 1;
            }
            b'!' => {
                if bytes.get(index + 1) == Some(&b'=') {
                    tokens.push(Token::BangEq);
                    index += 2;
                } else {
                    tokens.push(Token::Bang);
                    index += 1;
                }
            }
            b'=' => {
                if bytes.get(index + 1) == Some(&b'=') {
                    tokens.push(Token::EqEq);
                    index += 2;
                } else {
                    return Err(EngineError::new(
                        "Unexpected '=' in condition; use '==' for equality",
                    ));
                }
            }
            b'&' => {
                if bytes.get(index + 1) == Some(&b'&') {
                    tokens.push(Token::AndAnd);
                    index += 2;
                } else {
                    return Err(EngineError::new(
                        "Unexpected '&' in condition; use '&&' for logical AND",
                    ));
                }
            }
            b'|' => {
                if bytes.get(index + 1) == Some(&b'|') {
                    tokens.push(Token::OrOr);
                    index += 2;
                } else {
                    return Err(EngineError::new(
                        "Unexpected '|' in condition; use '||' for logical OR",
                    ));
                }
            }
            b'\'' | b'"' => {
                let quote = byte;
                index += 1;
                let mut value = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    let rest = &input[index..];
                    let Some(ch) = rest.chars().next() else {
                        break;
                    };
                    index += ch.len_utf8();
                    if ch == '\\' {
                        let next_rest = &input[index..];
                        let Some(escaped) = next_rest.chars().next() else {
                            return Err(EngineError::new(
                                "Unterminated escape sequence in string literal",
                            ));
                        };
                        index += escaped.len_utf8();
                        match escaped {
                            '\\' => value.push('\\'),
                            '\'' => value.push('\''),
                            '"' => value.push('"'),
                            other => {
                                return Err(EngineError::new(format!(
                                    "Unsupported escape sequence '\\{other}' in condition"
                                )));
                            }
                        }
                    } else if ch == char::from(quote) {
                        closed = true;
                        break;
                    } else {
                        value.push(ch);
                    }
                }
                if !closed {
                    return Err(EngineError::new("Unterminated string literal in condition"));
                }
                tokens.push(Token::Str(value));
            }
            b if is_ident_start(b) => {
                let start = index;
                index += 1;
                while bytes.get(index).copied().is_some_and(is_ident_continue) {
                    index += 1;
                }
                let ident = input
                    .get(start..index)
                    .ok_or_else(|| EngineError::new("Invalid identifier span in condition"))?;
                tokens.push(Token::Ident(ident.to_owned()));
            }
            _ => {
                let bad = input
                    .get(index..)
                    .and_then(|rest| rest.chars().next())
                    .unwrap_or_default();
                return Err(EngineError::new(format!(
                    "Unexpected character {bad:?} in condition"
                )));
            }
        }
    }

    Ok(tokens)
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let token = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(token)
    }

    fn check_depth(depth: usize) -> Result<usize, EngineError> {
        let next = depth + 1;
        if next > MAX_EXPR_AST_DEPTH {
            return Err(EngineError::new(format!(
                "Conditional expression exceeds maximum AST nesting depth of {MAX_EXPR_AST_DEPTH}"
            )));
        }
        Ok(next)
    }

    /// Parses left-associative `||` chains. Each iteration checks `depth + 1` against
    /// [`MAX_EXPR_AST_DEPTH`] for the right-hand operand while flat chain length is bounded by
    /// `MAX_TOKENS` (`256`) during lexing.
    fn parse_or(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_and(depth)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            let next_depth = Self::check_depth(depth)?;
            self.next();
            let right = self.parse_and(next_depth)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    /// Parses left-associative `&&` chains. Nesting depth (`(...)` / `!`) is bounded by
    /// [`MAX_EXPR_AST_DEPTH`], whereas flat chain length is bounded by `MAX_TOKENS` (`256`).
    fn parse_and(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_not(depth)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            let next_depth = Self::check_depth(depth)?;
            self.next();
            let right = self.parse_not(next_depth)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Expr, EngineError> {
        if matches!(self.peek(), Some(Token::Bang)) {
            let next_depth = Self::check_depth(depth)?;
            self.next();
            let inner = self.parse_not(next_depth)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_cmp(depth)
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let left = self.parse_primary(depth)?;
        match self.peek() {
            Some(Token::EqEq) => {
                let next_depth = Self::check_depth(depth)?;
                self.next();
                let right = self.parse_primary(next_depth)?;
                Ok(Expr::Eq(Box::new(left), Box::new(right)))
            }
            Some(Token::BangEq) => {
                let next_depth = Self::check_depth(depth)?;
                self.next();
                let right = self.parse_primary(next_depth)?;
                Ok(Expr::Ne(Box::new(left), Box::new(right)))
            }
            _ => Ok(left),
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let next_depth = Self::check_depth(depth)?;
        match self.next() {
            Some(Token::LParen) => {
                let inner = self.parse_or(next_depth)?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(EngineError::new("Expected closing ')' in condition")),
                }
            }
            Some(Token::Str(value)) => Ok(Expr::Str(value.clone())),
            Some(Token::Ident(name)) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    self.next();
                    if !matches!(self.next(), Some(Token::RParen)) {
                        return Err(EngineError::new(format!(
                            "Built-in predicate {name}() takes no arguments"
                        )));
                    }
                    let builtin = match name.as_str() {
                        "success" => BuiltinFn::Success,
                        "failure" => BuiltinFn::Failure,
                        "always" => BuiltinFn::Always,
                        "cancelled" => BuiltinFn::Cancelled,
                        other => {
                            return Err(EngineError::new(format!(
                                "Unknown built-in predicate {other:?}; allowed: success(), failure(), always(), cancelled()"
                            )));
                        }
                    };
                    return Ok(Expr::Call(builtin));
                }
                if name == "true" {
                    return Ok(Expr::Bool(true));
                }
                if name == "false" {
                    return Ok(Expr::Bool(false));
                }
                self.parse_reference(name)
            }
            Some(other) => Err(EngineError::new(format!(
                "Unexpected token {other:?} in condition"
            ))),
            None => Err(EngineError::new("Unexpected end of conditional expression")),
        }
    }

    fn parse_reference(&mut self, root: &str) -> Result<Expr, EngineError> {
        match root {
            "env" => {
                self.expect_dot()?;
                let key = self.expect_ident("environment variable name")?;
                Ok(Expr::Ref(PathRef::Env(key)))
            }
            "vars" => {
                self.expect_dot()?;
                let key = self.expect_ident("variable name")?;
                Ok(Expr::Ref(PathRef::Var(key)))
            }
            "matrix" => {
                self.expect_dot()?;
                let key = self.expect_ident("matrix axis name")?;
                Ok(Expr::Ref(PathRef::Matrix(key)))
            }
            "event" => {
                self.expect_dot()?;
                let key = self.expect_ident("event field name")?;
                Ok(Expr::Ref(PathRef::Event(key)))
            }
            "needs" => {
                self.expect_dot()?;
                let job_id = self.expect_ident("dependency job ID")?;
                self.expect_dot()?;
                let field = self.expect_ident("needs property ('result' or 'outputs')")?;
                match field.as_str() {
                    "result" => Ok(Expr::Ref(PathRef::NeedsResult { job_id })),
                    "outputs" => {
                        self.expect_dot()?;
                        let key = self.expect_ident("output key")?;
                        Ok(Expr::Ref(PathRef::NeedsOutput { job_id, key }))
                    }
                    other => Err(EngineError::new(format!(
                        "Unsupported needs property {other:?}; expected 'result' or 'outputs'"
                    ))),
                }
            }
            other => Err(EngineError::new(format!(
                "Unknown identifier {other:?}; expected boolean literal, predicate, or env/vars/matrix/event/needs reference"
            ))),
        }
    }

    fn expect_dot(&mut self) -> Result<(), EngineError> {
        match self.next() {
            Some(Token::Dot) => Ok(()),
            _ => Err(EngineError::new("Expected '.' in reference path")),
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<String, EngineError> {
        match self.next() {
            Some(Token::Ident(name)) => Ok(name.clone()),
            _ => Err(EngineError::new(format!("Expected {label} after '.'"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_predicates_references_and_boolean_precedence() {
        let mut ctx = EvalContext::default();
        ctx.dependency_results
            .insert("build".into(), Status::Passed);
        ctx.dependency_outputs.insert(
            "build".into(),
            BTreeMap::from([("artifact".into(), "ready".into())]),
        );
        ctx.env.insert("DEPLOY_ENV".into(), "staging".into());
        ctx.vars.insert("smoke".into(), "true".into());
        ctx.event.insert("type".into(), "push".into());
        ctx.event.insert("branch".into(), "main".into());

        assert!(Condition::parse("success()").unwrap().evaluate(&ctx));
        assert!(
            Condition::parse("event.type == 'push' && event.branch == 'main'")
                .unwrap()
                .evaluate(&ctx)
        );
        assert!(
            !Condition::parse("event.type == 'tag'")
                .unwrap()
                .evaluate(&ctx)
        );
        assert!(!Condition::parse("failure()").unwrap().evaluate(&ctx));
        assert!(Condition::parse("always()").unwrap().evaluate(&ctx));
        assert!(!Condition::parse("cancelled()").unwrap().evaluate(&ctx));
        assert!(
            Condition::parse(
                "needs.build.result == 'passed' && needs.build.outputs.artifact == \"ready\" && env.DEPLOY_ENV != 'prod'"
            )
            .unwrap()
            .evaluate(&ctx)
        );
        assert!(
            Condition::parse("vars.smoke == true")
                .unwrap()
                .evaluate(&ctx)
        );
        assert!(
            Condition::parse("false && true || true")
                .unwrap()
                .evaluate(&ctx)
        );
        assert!(
            !Condition::parse("!(env.DEPLOY_ENV == 'staging')")
                .unwrap()
                .evaluate(&ctx)
        );

        // Failed dependency flips success() -> false and failure() -> true.
        ctx.dependency_results
            .insert("build".into(), Status::Failed);
        assert!(!Condition::parse("success()").unwrap().evaluate(&ctx));
        assert!(Condition::parse("failure()").unwrap().evaluate(&ctx));
        assert!(Condition::parse("always()").unwrap().evaluate(&ctx));

        // Cancellation flips success() and failure() -> false, cancelled() and always() -> true.
        ctx.run_cancelled = true;
        assert!(!Condition::parse("success()").unwrap().evaluate(&ctx));
        assert!(!Condition::parse("failure()").unwrap().evaluate(&ctx));
        assert!(Condition::parse("cancelled()").unwrap().evaluate(&ctx));
        assert!(Condition::parse("always()").unwrap().evaluate(&ctx));
    }

    #[test]
    fn rejects_malformed_oversized_and_deeply_nested_expressions() {
        assert!(Condition::parse("").is_err());
        assert!(Condition::parse("   ").is_err());
        assert!(Condition::parse("unknown()").is_err());
        assert!(Condition::parse("needs.build.unknown == 'x'").is_err());
        assert!(Condition::parse("env.FOO = 'bar'").is_err());
        assert!(Condition::parse("'unterminated").is_err());
        assert!(Condition::parse("success()\n").is_ok()); // trimmed newline OK
        assert!(Condition::parse("env.A == '\x00'").is_err());
        assert!(Condition::parse(&"a".repeat(MAX_EXPR_BYTES + 1)).is_err());

        let too_deep = format!(
            "{}true{}",
            "(".repeat(MAX_EXPR_AST_DEPTH + 1),
            ")".repeat(MAX_EXPR_AST_DEPTH + 1)
        );
        assert!(Condition::parse(&too_deep).is_err());
    }
}
