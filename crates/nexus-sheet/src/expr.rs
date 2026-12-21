// =============================================================================
// File: crates/nexus-sheet/src/expr.rs
// Purpose: tokenizer and parser for `.nxs` formulas (row OMS-E1; docs/files/nxs-sheet-format.md). Formulas are a
//          closed expression language: numbers with units, `±`, text, booleans, names, `Sheet.Col`, `[i]`,
//          `.method(...)`, function calls, arithmetic, comparisons and `and` / `or` / `not`.
// Inputs:  formula text from sheet files and the command line (UNTRUSTED).
// Outputs: an `Expr` tree or an error with its byte offset and a `help:` hint.
// Security controls: never evaluates text as code (CWE-94/95): a hand-written recursive-descent parser builds
//          plain data. Formula length capped at MAX_EXPR_LEN bytes and nesting at MAX_DEPTH (CWE-400, CWE-674).
// Dependencies: num-rational / num-bigint (exact number literals).
// =============================================================================

use crate::units;
use crate::value::Num;
use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::ToPrimitive;

/// Longest formula accepted. SECURITY: bounds tokenizing and parsing work (CWE-400).
pub const MAX_EXPR_LEN: usize = 4096;
/// Deepest nesting accepted. SECURITY: bounds recursion (CWE-674).
pub const MAX_DEPTH: usize = 64;

/// A parse error: byte offset inside the formula, message, optional hint.
#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    /// Byte offset in the formula text.
    pub at: usize,
    /// What is wrong.
    pub msg: String,
    /// What to write instead.
    pub help: Option<String>,
}

fn perr(at: usize, msg: impl Into<String>, help: Option<&str>) -> ParseError {
    ParseError {
        at,
        msg: msg.into(),
        help: help.map(str::to_string),
    }
}

/// Binary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    /// `a ± b`: a value with an uncertainty.
    Pm,
}

/// A formula tree. Every node keeps the byte offset it starts at, for error positions.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A number literal (already in base units).
    Num(Num, usize),
    /// A text literal.
    Text(String, usize),
    /// `true` / `false`.
    Bool(bool, usize),
    /// A name: a constant, or a column of the current sheet (its value on the current row).
    Name(String, usize),
    /// `Sheet.Col`: a whole column of a named sheet.
    Field(String, String, usize),
    /// `x[i]`: one row of a column.
    Index(Box<Expr>, Box<Expr>, usize),
    /// `f(args)`.
    Call(String, Vec<Expr>, usize),
    /// `x.m(args)`.
    Method(Box<Expr>, String, Vec<Expr>, usize),
    /// `-x` or `not x`.
    Neg(Box<Expr>, usize),
    Not(Box<Expr>, usize),
    /// `a op b`.
    Bin(Op, Box<Expr>, Box<Expr>, usize),
}

impl Expr {
    /// Byte offset where the node starts.
    pub fn at(&self) -> usize {
        match self {
            Expr::Num(_, a)
            | Expr::Text(_, a)
            | Expr::Bool(_, a)
            | Expr::Name(_, a)
            | Expr::Field(_, _, a)
            | Expr::Index(_, _, a)
            | Expr::Call(_, _, a)
            | Expr::Method(_, _, _, a)
            | Expr::Neg(_, a)
            | Expr::Not(_, a)
            | Expr::Bin(_, _, _, a) => *a,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(Num),
    Text(String),
    Ident(String),
    Sym(&'static str),
    End,
}

/// Parses a number literal at the start of `s`: digits, optional `.digits`, optional concise uncertainty `(d)`,
/// optional exponent `e±d`, then an optional unit written straight after (or after one space when
/// `space_unit`). Returns the number and the bytes used.
pub fn number_prefix(s: &str, space_unit: bool) -> Result<Option<(Num, usize)>, String> {
    let b = s.as_bytes();
    let mut i = 0;
    let digits = |i: &mut usize| {
        let st = *i;
        while *i < b.len() && (b[*i].is_ascii_digit() || b[*i] == b'_') {
            *i += 1;
        }
        s[st..*i].replace('_', "")
    };
    let int = digits(&mut i);
    if int.is_empty() {
        return Ok(None);
    }
    let mut frac = String::new();
    if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
        i += 1;
        frac = digits(&mut i);
    }
    let mut conc: Option<String> = None;
    if i < b.len() && b[i] == b'(' {
        let mut j = i + 1;
        let d = digits(&mut j);
        if !d.is_empty() && j < b.len() && b[j] == b')' {
            conc = Some(d);
            i = j + 1;
        }
    }
    let mut exp: i64 = 0;
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        let neg = j < b.len() && b[j] == b'-';
        if j < b.len() && (b[j] == b'-' || b[j] == b'+') {
            j += 1;
        }
        let d = digits(&mut j);
        if !d.is_empty() {
            exp = d.parse::<i64>().map_err(|_| "exponent too large")?;
            if exp > 300 {
                return Err("exponents must be -300..300".into());
            }
            if neg {
                exp = -exp;
            }
            i = j;
        }
    }
    if int.len() + frac.len() > 400 {
        return Err("number has too many digits (over 400)".into());
    }
    let mant = BigInt::parse_bytes(format!("{int}{frac}").as_bytes(), 10).ok_or("bad number")?;
    let ten = |e: i64| BigRational::from_integer(BigInt::from(10).pow(e.unsigned_abs() as u32));
    let scale = exp - frac.len() as i64;
    let mut v = BigRational::from_integer(mant);
    v = if scale >= 0 {
        v * ten(scale)
    } else {
        v / ten(scale)
    };
    let unc = match conc {
        Some(d) => {
            let u = BigRational::from_integer(
                BigInt::parse_bytes(d.as_bytes(), 10).ok_or("bad uncertainty")?,
            );
            Some(if scale >= 0 {
                u * ten(scale)
            } else {
                u / ten(scale)
            })
        }
        None => None,
    };
    // A unit written straight after the number (or after one space in a table cell).
    let mut j = i;
    if space_unit && j < b.len() && b[j] == b' ' && s[j + 1..].starts_with(units::is_unit_char) {
        j += 1;
    }
    let mut n = Num::plain(v);
    if s[j..].starts_with(units::is_unit_char) && !s[j..].starts_with(['e', 'E'])
        || s[j..].starts_with('%')
    {
        let mut k = j;
        let bytes = s.as_bytes();
        loop {
            while k < s.len() && s[k..].starts_with(units::is_unit_char) {
                k += s[k..].chars().next().map(char::len_utf8).unwrap_or(1);
            }
            if k < s.len() && bytes[k] == b'^' {
                k += 1;
                while k < s.len() && (bytes[k].is_ascii_digit() || bytes[k] == b'-') {
                    k += 1;
                }
            }
            if k + 1 < s.len()
                && matches!(bytes[k], b'/' | b'*')
                && s[k + 1..].starts_with(units::is_unit_char)
            {
                k += 1;
                continue;
            }
            break;
        }
        let unit =
            units::parse(&s[j..k]).map_err(|e| format!("{e}; known units: {}", units::ATOMS))?;
        n = Num::with_unit(n.v, &unit);
        if let Some(u) = unc {
            n.unc = Some((u * &unit.factor).to_f64().unwrap_or(f64::NAN));
        }
        return Ok(Some((n, k)));
    }
    n.unc = unc.map(|u| u.to_f64().unwrap_or(f64::NAN));
    Ok(Some((n, i)))
}

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, ParseError> {
    if src.len() > MAX_EXPR_LEN {
        return Err(perr(
            0,
            format!("formula longer than {MAX_EXPR_LEN} bytes"),
            Some("split it into helper columns"),
        ));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < src.len() {
        let rest = &src[i..];
        let c = rest.chars().next().unwrap_or(' ');
        if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        }
        if c.is_ascii_digit() {
            match number_prefix(rest, false) {
                Ok(Some((n, used))) => {
                    out.push((Tok::Num(n), i));
                    i += used;
                    continue;
                }
                Ok(None) => {}
                Err(e) => return Err(perr(i, e, None)),
            }
        }
        if c.is_alphabetic() || c == '_' {
            let end = rest
                .find(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .unwrap_or(rest.len());
            out.push((Tok::Ident(rest[..end].to_string()), i));
            i += end;
            continue;
        }
        if c == '\'' || c == '"' {
            let close = rest[1..]
                .find(c)
                .ok_or_else(|| perr(i, "text is not closed", Some("end it with the same quote")))?;
            out.push((Tok::Text(rest[1..1 + close].to_string()), i));
            i += close + 2;
            continue;
        }
        const SYMS: [&str; 19] = [
            "==", "!=", "<=", ">=", "+/-", "±", "+", "-", "*", "/", "^", "<", ">", "(", ")", ",",
            ".", "[", "]",
        ];
        let sym = SYMS.iter().find(|s| rest.starts_with(**s));
        match sym {
            Some(s) => {
                out.push((Tok::Sym(if *s == "+/-" { "±" } else { s }), i));
                i += s.len();
            }
            None if c == '=' => {
                return Err(perr(
                    i,
                    "`=` is not a comparison here",
                    Some("write `==` to compare, `:=` only starts a column formula"),
                ))
            }
            None => return Err(perr(i, format!("unexpected `{c}`"), None)),
        }
    }
    out.push((Tok::End, src.len()));
    Ok(out)
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    pos: usize,
    depth: usize,
}

/// Parses one formula.
///
/// # Errors
/// The first syntax error, with its byte offset and a hint.
///
/// # Security
/// Length and depth caps (CWE-400, CWE-674); produces data only (CWE-94).
pub fn parse(src: &str) -> Result<Expr, ParseError> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        depth: 0,
    };
    let e = p.or()?;
    match p.peek() {
        Tok::End => Ok(e),
        _ => Err(perr(
            p.at(),
            "unexpected text after the formula",
            Some("join parts with an operator such as `+` or `and`"),
        )),
    }
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos].0
    }
    fn at(&self) -> usize {
        self.toks[self.pos].1
    }
    fn is(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Sym(x) if *x == s)
    }
    fn word(&self, w: &str) -> bool {
        matches!(self.peek(), Tok::Ident(x) if x == w)
    }
    fn expect(&mut self, s: &str) -> Result<(), ParseError> {
        if self.is(s) {
            self.pos += 1;
            Ok(())
        } else {
            Err(perr(self.at(), format!("expected `{s}`"), None))
        }
    }
    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(perr(
                self.at(),
                format!("formula nested deeper than {MAX_DEPTH}"),
                None,
            ));
        }
        Ok(())
    }

    fn or(&mut self) -> Result<Expr, ParseError> {
        let mut l = self.and()?;
        while self.word("or") {
            let at = self.at();
            self.pos += 1;
            l = Expr::Bin(Op::Or, Box::new(l), Box::new(self.and()?), at);
        }
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, ParseError> {
        let mut l = self.not()?;
        while self.word("and") {
            let at = self.at();
            self.pos += 1;
            l = Expr::Bin(Op::And, Box::new(l), Box::new(self.not()?), at);
        }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, ParseError> {
        if self.word("not") {
            let at = self.at();
            self.pos += 1;
            self.enter()?;
            let e = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e), at));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, ParseError> {
        let l = self.sum()?;
        let op = match self.peek() {
            Tok::Sym("==") => Op::Eq,
            Tok::Sym("!=") => Op::Ne,
            Tok::Sym("<") => Op::Lt,
            Tok::Sym("<=") => Op::Le,
            Tok::Sym(">") => Op::Gt,
            Tok::Sym(">=") => Op::Ge,
            _ => return Ok(l),
        };
        let at = self.at();
        self.pos += 1;
        Ok(Expr::Bin(op, Box::new(l), Box::new(self.sum()?), at))
    }
    fn sum(&mut self) -> Result<Expr, ParseError> {
        let mut l = self.prod()?;
        loop {
            let op = if self.is("+") {
                Op::Add
            } else if self.is("-") {
                Op::Sub
            } else {
                return Ok(l);
            };
            let at = self.at();
            self.pos += 1;
            l = Expr::Bin(op, Box::new(l), Box::new(self.prod()?), at);
        }
    }
    fn prod(&mut self) -> Result<Expr, ParseError> {
        let mut l = self.unary()?;
        loop {
            let op = if self.is("*") {
                Op::Mul
            } else if self.is("/") {
                Op::Div
            } else {
                return Ok(l);
            };
            let at = self.at();
            self.pos += 1;
            l = Expr::Bin(op, Box::new(l), Box::new(self.unary()?), at);
        }
    }
    fn unary(&mut self) -> Result<Expr, ParseError> {
        if self.is("-") {
            let at = self.at();
            self.pos += 1;
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Neg(Box::new(e), at));
        }
        self.power()
    }
    fn power(&mut self) -> Result<Expr, ParseError> {
        let base = self.pm()?;
        if self.is("^") {
            let at = self.at();
            self.pos += 1;
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Bin(Op::Pow, Box::new(base), Box::new(e), at));
        }
        Ok(base)
    }
    /// `±` binds tighter than every other operator: `10 ± 0.1 ^ 2` is `(10 ± 0.1) ^ 2`.
    fn pm(&mut self) -> Result<Expr, ParseError> {
        let v = self.postfix()?;
        if self.is("±") {
            let at = self.at();
            self.pos += 1;
            return Ok(Expr::Bin(
                Op::Pm,
                Box::new(v),
                Box::new(self.postfix()?),
                at,
            ));
        }
        Ok(v)
    }
    fn postfix(&mut self) -> Result<Expr, ParseError> {
        let mut e = self.primary()?;
        loop {
            if self.is(".") {
                self.pos += 1;
                let at = self.at();
                let Tok::Ident(name) = self.peek().clone() else {
                    return Err(perr(at, "expected a name after `.`", None));
                };
                self.pos += 1;
                if self.is("(") {
                    let args = self.args()?;
                    e = Expr::Method(Box::new(e), name, args, at);
                } else if let Expr::Name(sheet, sat) = e {
                    e = Expr::Field(sheet, name, sat);
                } else {
                    return Err(perr(
                        at,
                        "only `Sheet.Column` or `.method()` may follow `.`",
                        None,
                    ));
                }
            } else if self.is("[") {
                let at = self.at();
                self.pos += 1;
                self.enter()?;
                let i = self.or()?;
                self.depth -= 1;
                self.expect("]")?;
                e = Expr::Index(Box::new(e), Box::new(i), at);
            } else {
                return Ok(e);
            }
        }
    }
    fn args(&mut self) -> Result<Vec<Expr>, ParseError> {
        self.expect("(")?;
        self.enter()?;
        let mut v = Vec::new();
        if !self.is(")") {
            loop {
                v.push(self.or()?);
                if v.len() > 16 {
                    return Err(perr(self.at(), "more than 16 arguments", None));
                }
                if self.is(",") {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect(")")?;
        self.depth -= 1;
        Ok(v)
    }
    fn primary(&mut self) -> Result<Expr, ParseError> {
        let at = self.at();
        match self.peek().clone() {
            Tok::Num(n) => {
                self.pos += 1;
                Ok(Expr::Num(n, at))
            }
            Tok::Text(t) => {
                self.pos += 1;
                Ok(Expr::Text(t, at))
            }
            Tok::Ident(w) if w == "true" || w == "false" => {
                self.pos += 1;
                Ok(Expr::Bool(w == "true", at))
            }
            Tok::Ident(w) => {
                self.pos += 1;
                if self.is("(") {
                    let args = self.args()?;
                    Ok(Expr::Call(w, args, at))
                } else {
                    Ok(Expr::Name(w, at))
                }
            }
            Tok::Sym("(") => {
                self.pos += 1;
                self.enter()?;
                let e = self.or()?;
                self.depth -= 1;
                self.expect(")")?;
                Ok(e)
            }
            Tok::End => Err(perr(
                at,
                "the formula ends too early",
                Some("finish the expression"),
            )),
            Tok::Sym(s) => Err(perr(at, format!("unexpected `{s}`"), None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_units_and_precedence() {
        let e = parse("Warm / Cold - 1").unwrap();
        assert!(matches!(e, Expr::Bin(Op::Sub, _, _, _)));
        let e = parse("10 ± 0.1 ^ 2").unwrap();
        assert!(
            matches!(e, Expr::Bin(Op::Pow, ref b, _, _) if matches!(**b, Expr::Bin(Op::Pm, _, _, _)))
        );
        let Expr::Num(n, _) = parse("250ms").unwrap() else {
            panic!()
        };
        assert_eq!(n.v, BigRational::new(1.into(), 4.into()));
        let Expr::Num(n, _) = parse("10.5(3)").unwrap() else {
            panic!()
        };
        assert!((n.unc.unwrap() - 0.3).abs() < 1e-12);
        assert!(
            matches!(parse("Bench.Cold.sum()").unwrap(), Expr::Method(_, ref m, _, _) if m == "sum")
        );
    }

    #[test]
    fn errors_have_positions_and_help() {
        let e = parse("Cold = 5").unwrap_err();
        assert_eq!(e.at, 5);
        assert!(e.help.unwrap().contains("=="));
        assert!(parse(&"(".repeat(100)).unwrap_err().msg.contains("nested"));
        assert!(parse("5parsec").unwrap_err().msg.contains("unknown unit"));
    }
}
