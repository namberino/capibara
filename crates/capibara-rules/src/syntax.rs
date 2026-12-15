//! The syntax of rule files: the lexer, the abstract syntax tree, and the
//! parser.
//!
//! ```text
//! file      = { rule | clause } ;
//! rule      = "rule" name "{" [ meta ] { clause } "}" ;
//! name      = identifier { "." identifier } ;
//! meta      = "meta" "{" { identifier "=" value } "}" ;
//! value     = string | integer | identifier | "[" [ value { "," value } ] "]" ;
//! clause    = atom [ ":-" literal { "," literal } ] "." ;
//! literal   = "not" atom | atom | term comparison term
//!           | "count" "(" variable { "," variable } ";" literal { "," literal } ")"
//!             comparison term ;
//! atom      = identifier "(" [ term { "," term } ] ")" [ "from" sources ] ;
//! sources   = identifier | "[" identifier { "," identifier } "]" ;
//! term      = variable | "_" | integer | string | name ;
//! ```
//!
//! Identifiers start with a lowercase letter, and variables with an
//! uppercase letter. Integers are decimal or hexadecimal with `0x`, and may
//! have a minus sign, which makes them 64-bit two's complement values.
//! Strings are in double quotes. Comments start with `#`.

use std::fmt;

use thiserror::Error;

/// A position in a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// The line, from 1.
    pub line: usize,
    /// The column, from 1, in characters.
    pub column: usize,
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// A syntax error.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{position}: {message}")]
pub struct SyntaxError {
    /// Where the error is.
    pub position: Position,
    /// What is wrong.
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Identifier(String),
    Variable(String),
    Underscore,
    Integer(u64),
    String(String),
    LeftParen,
    RightParen,
    LeftBrace,
    RightBrace,
    LeftBracket,
    RightBracket,
    Comma,
    Semicolon,
    Dot,
    Implies,
    Compare(Comparison),
    End,
}

/// A comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Comparison {
    /// `=`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Comparison::Eq => "=",
            Comparison::Ne => "!=",
            Comparison::Lt => "<",
            Comparison::Le => "<=",
            Comparison::Gt => ">",
            Comparison::Ge => ">=",
        })
    }
}

fn tokenize(text: &str) -> Result<Vec<(Token, Position)>, SyntaxError> {
    let mut tokens = Vec::new();
    let characters: Vec<char> = text.chars().collect();
    let (mut index, mut line, mut column) = (0, 1, 1);
    let error = |line, column, message: String| SyntaxError {
        position: Position { line, column },
        message,
    };
    while index < characters.len() {
        let character = characters[index];
        let position = Position { line, column };
        let advance = |count: usize, index: &mut usize, column: &mut usize| {
            *index += count;
            *column += count;
        };
        match character {
            '\n' => {
                index += 1;
                line += 1;
                column = 1;
            }
            c if c.is_whitespace() => advance(1, &mut index, &mut column),
            '#' => {
                while index < characters.len() && characters[index] != '\n' {
                    index += 1;
                }
            }
            '(' | ')' | '{' | '}' | '[' | ']' | ',' | ';' | '.' => {
                tokens.push((
                    match character {
                        '(' => Token::LeftParen,
                        ')' => Token::RightParen,
                        '{' => Token::LeftBrace,
                        '}' => Token::RightBrace,
                        '[' => Token::LeftBracket,
                        ']' => Token::RightBracket,
                        ',' => Token::Comma,
                        ';' => Token::Semicolon,
                        _ => Token::Dot,
                    },
                    position,
                ));
                advance(1, &mut index, &mut column);
            }
            ':' if characters.get(index + 1) == Some(&'-') => {
                tokens.push((Token::Implies, position));
                advance(2, &mut index, &mut column);
            }
            '=' => {
                tokens.push((Token::Compare(Comparison::Eq), position));
                advance(1, &mut index, &mut column);
            }
            '!' | '<' | '>' => {
                let equals = characters.get(index + 1) == Some(&'=');
                let comparison = match (character, equals) {
                    ('!', true) => Comparison::Ne,
                    ('<', false) => Comparison::Lt,
                    ('<', true) => Comparison::Le,
                    ('>', false) => Comparison::Gt,
                    ('>', true) => Comparison::Ge,
                    _ => return Err(error(line, column, "expected != ".into())),
                };
                tokens.push((Token::Compare(comparison), position));
                advance(if equals { 2 } else { 1 }, &mut index, &mut column);
            }
            '"' => {
                let mut value = String::new();
                let mut end = index + 1;
                loop {
                    match characters.get(end) {
                        None | Some('\n') => {
                            return Err(error(line, column, "unfinished string".into()));
                        }
                        Some('"') => break,
                        Some('\\') => {
                            let escape = characters.get(end + 1).copied();
                            value.push(match escape {
                                Some('"') => '"',
                                Some('\\') => '\\',
                                Some('n') => '\n',
                                Some('r') => '\r',
                                Some('t') => '\t',
                                Some('u') => {
                                    // The escape is \u{...}: without the
                                    // brace, the digits would start before
                                    // the closing brace.
                                    if characters.get(end + 2) != Some(&'{') {
                                        return Err(error(line, column, "bad \\u escape".into()));
                                    }
                                    let close = characters[end..]
                                        .iter()
                                        .position(|&c| c == '}')
                                        .ok_or_else(|| {
                                            error(line, column, "bad \\u escape".into())
                                        })?;
                                    let digits: String =
                                        characters[end + 3..end + close].iter().collect();
                                    let code = u32::from_str_radix(&digits, 16)
                                        .ok()
                                        .and_then(char::from_u32)
                                        .ok_or_else(|| {
                                            error(line, column, "bad \\u escape".into())
                                        })?;
                                    end += close - 1;
                                    code
                                }
                                other => {
                                    return Err(error(
                                        line,
                                        column,
                                        format!("unknown escape {other:?}"),
                                    ));
                                }
                            });
                            end += 2;
                        }
                        Some(&c) => {
                            value.push(c);
                            end += 1;
                        }
                    }
                }
                tokens.push((Token::String(value), position));
                let count = end + 1 - index;
                advance(count, &mut index, &mut column);
            }
            c if c.is_ascii_digit()
                || (c == '-' && characters.get(index + 1).is_some_and(char::is_ascii_digit)) =>
            {
                let negative = c == '-';
                let start = if negative { index + 1 } else { index };
                let mut end = start;
                while end < characters.len() && characters[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                let digits: String = characters[start..end].iter().collect();
                let magnitude = match digits.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => digits.parse(),
                }
                .map_err(|_| error(line, column, format!("bad number {digits:?}")))?;
                let value = if negative {
                    0u64.wrapping_sub(magnitude)
                } else {
                    magnitude
                };
                tokens.push((Token::Integer(value), position));
                let count = end - index;
                advance(count, &mut index, &mut column);
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut end = index;
                while end < characters.len()
                    && (characters[end].is_ascii_alphanumeric() || characters[end] == '_')
                {
                    end += 1;
                }
                let word: String = characters[index..end].iter().collect();
                let token = if word == "_" {
                    Token::Underscore
                } else if word.starts_with(|c: char| c.is_ascii_uppercase()) {
                    Token::Variable(word)
                } else if word.starts_with('_') {
                    return Err(error(
                        line,
                        column,
                        format!("names can't start with _: {word}"),
                    ));
                } else {
                    Token::Identifier(word)
                };
                tokens.push((token, position));
                let count = end - index;
                advance(count, &mut index, &mut column);
            }
            other => {
                return Err(error(
                    line,
                    column,
                    format!("unexpected character {other:?}"),
                ));
            }
        }
    }
    tokens.push((Token::End, Position { line, column }));
    Ok(tokens)
}

/// A term.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Term {
    /// A variable.
    Variable(String),
    /// The anonymous variable `_`.
    Wildcard,
    /// An integer.
    Integer(u64),
    /// A string.
    String(String),
    /// A dotted name, which names a rule.
    Name(String),
}

impl fmt::Display for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Term::Variable(name) | Term::Name(name) => f.write_str(name),
            Term::Wildcard => f.write_str("_"),
            Term::Integer(value) => write!(f, "{}", capibara_facts::Term::Int(*value)),
            Term::String(text) => write!(f, "{}", capibara_facts::Term::str(text)),
        }
    }
}

/// An atom: a predicate applied to terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atom {
    /// The predicate.
    pub predicate: String,
    /// The terms.
    pub terms: Vec<Term>,
    /// The sources that facts matching the atom must come from, sorted, or
    /// nothing for facts from any source.
    pub sources: Vec<String>,
    /// Where the atom starts.
    pub position: Position,
}

/// A literal in the body of a clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    /// An atom that must hold.
    Positive(Atom),
    /// An atom that must not hold.
    Negative(Atom),
    /// A comparison.
    Compare {
        /// The left term.
        left: Term,
        /// The operator.
        op: Comparison,
        /// The right term.
        right: Term,
        /// Where the comparison starts.
        position: Position,
    },
    /// A count of distinct values for which literals hold, compared with a
    /// term.
    Count {
        /// The variables whose values are counted.
        variables: Vec<String>,
        /// The literals.
        body: Vec<Literal>,
        /// The operator.
        op: Comparison,
        /// The term to compare the count with.
        bound: Term,
        /// Where the count starts.
        position: Position,
    },
}

impl Literal {
    /// Returns where the literal starts.
    pub fn position(&self) -> Position {
        match self {
            Literal::Positive(atom) | Literal::Negative(atom) => atom.position,
            Literal::Compare { position, .. } | Literal::Count { position, .. } => *position,
        }
    }
}

impl fmt::Display for Atom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(", self.predicate)?;
        for (index, term) in self.terms.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{term}")?;
        }
        f.write_str(")")?;
        match self.sources.as_slice() {
            [] => Ok(()),
            [source] => write!(f, " from {source}"),
            sources => write!(f, " from [{}]", sources.join(", ")),
        }
    }
}

impl fmt::Display for Literal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Literal::Positive(atom) => write!(f, "{atom}"),
            Literal::Negative(atom) => write!(f, "not {atom}"),
            Literal::Compare {
                left, op, right, ..
            } => write!(f, "{left} {op} {right}"),
            Literal::Count {
                variables,
                body,
                op,
                bound,
                ..
            } => {
                write!(f, "count({}; ", variables.join(", "))?;
                for (index, literal) in body.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{literal}")?;
                }
                write!(f, ") {op} {bound}")
            }
        }
    }
}

/// A clause: a head that holds when the body does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    /// The head.
    pub head: Atom,
    /// The body. A fact has an empty body.
    pub body: Vec<Literal>,
}

/// A metadata value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaValue {
    /// A string.
    String(String),
    /// An integer.
    Integer(u64),
    /// An identifier, such as a scope.
    Identifier(String),
    /// A list.
    List(Vec<MetaValue>),
}

impl MetaValue {
    /// Returns the strings of a list, or the string itself.
    pub fn strings(&self) -> Vec<String> {
        match self {
            MetaValue::String(text) | MetaValue::Identifier(text) => vec![text.clone()],
            MetaValue::Integer(value) => vec![value.to_string()],
            MetaValue::List(items) => items.iter().flat_map(MetaValue::strings).collect(),
        }
    }
}

/// A rule: metadata and the clauses of its `match` predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDef {
    /// The name, without the pack name.
    pub name: String,
    /// The metadata, in order.
    pub meta: Vec<(String, MetaValue)>,
    /// The clauses.
    pub clauses: Vec<Clause>,
    /// Where the rule starts.
    pub position: Position,
}

impl RuleDef {
    /// Returns a metadata value.
    pub fn meta(&self, key: &str) -> Option<&MetaValue> {
        self.meta
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
}

/// The contents of a rule file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleFile {
    /// The rules.
    pub rules: Vec<RuleDef>,
    /// Clauses outside rules, which define helper predicates.
    pub clauses: Vec<Clause>,
}

/// Parses a rule file.
pub fn parse(text: &str) -> Result<RuleFile, SyntaxError> {
    let tokens = tokenize(text)?;
    let mut parser = Parser {
        tokens,
        index: 0,
        depth: 0,
    };
    let mut file = RuleFile::default();
    while parser.peek() != &Token::End {
        if parser.peek() == &Token::Identifier("rule".into())
            && matches!(parser.peek_at(1), Token::Identifier(_))
        {
            file.rules.push(parser.rule()?);
        } else {
            file.clauses.push(parser.clause()?);
        }
    }
    Ok(file)
}

/// Parses an ad hoc query: the literals of a clause body, separated by
/// commas, with an optional period at the end.
pub fn parse_query(text: &str) -> Result<Vec<Literal>, SyntaxError> {
    let tokens = tokenize(text)?;
    let mut parser = Parser {
        tokens,
        index: 0,
        depth: 0,
    };
    if parser.peek() == &Token::End {
        return parser.error("the query is empty");
    }
    let literals = parser.literals()?;
    if parser.peek() == &Token::Dot {
        parser.next();
    }
    if parser.peek() != &Token::End {
        return parser.error(format!(
            "expected , or the end of the query, found {}",
            describe(parser.peek())
        ));
    }
    Ok(literals)
}

/// The deepest that counts may nest. Deeper input could overflow the
/// stack of the recursive parser and compiler.
const MAX_NESTING: usize = 64;

struct Parser {
    tokens: Vec<(Token, Position)>,
    index: usize,
    /// How many counts enclose the literal being parsed.
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.index].0
    }

    fn peek_at(&self, offset: usize) -> &Token {
        &self.tokens[(self.index + offset).min(self.tokens.len() - 1)].0
    }

    fn position(&self) -> Position {
        self.tokens[self.index].1
    }

    fn next(&mut self) -> Token {
        let token = self.tokens[self.index].0.clone();
        if self.index + 1 < self.tokens.len() {
            self.index += 1;
        }
        token
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, SyntaxError> {
        Err(SyntaxError {
            position: self.position(),
            message: message.into(),
        })
    }

    fn expect(&mut self, token: Token, what: &str) -> Result<(), SyntaxError> {
        if self.peek() == &token {
            self.next();
            Ok(())
        } else {
            self.error(format!("expected {what}, found {}", describe(self.peek())))
        }
    }

    fn identifier(&mut self, what: &str) -> Result<String, SyntaxError> {
        match self.peek().clone() {
            Token::Identifier(name) => {
                self.next();
                Ok(name)
            }
            other => self.error(format!("expected {what}, found {}", describe(&other))),
        }
    }

    /// Parses a dotted name.
    fn name(&mut self) -> Result<String, SyntaxError> {
        let mut name = self.identifier("a name")?;
        while self.peek() == &Token::Dot && matches!(self.peek_at(1), Token::Identifier(_)) {
            self.next();
            name.push('.');
            name.push_str(&self.identifier("a name")?);
        }
        Ok(name)
    }

    fn rule(&mut self) -> Result<RuleDef, SyntaxError> {
        let position = self.position();
        self.next();
        let name = self.name()?;
        self.expect(Token::LeftBrace, "{ after the rule name")?;
        let mut meta = Vec::new();
        if self.peek() == &Token::Identifier("meta".into()) && self.peek_at(1) == &Token::LeftBrace
        {
            self.next();
            self.next();
            while self.peek() != &Token::RightBrace {
                let key = self.identifier("a metadata key")?;
                if meta.iter().any(|(existing, _)| existing == &key) {
                    return self.error(format!("metadata key {key} appears twice"));
                }
                self.expect(Token::Compare(Comparison::Eq), "= after the metadata key")?;
                let value = self.meta_value()?;
                meta.push((key, value));
            }
            self.next();
        }
        let mut clauses = Vec::new();
        while self.peek() != &Token::RightBrace {
            if self.peek() == &Token::End {
                return self.error("expected } at the end of the rule");
            }
            clauses.push(self.clause()?);
        }
        self.next();
        Ok(RuleDef {
            name,
            meta,
            clauses,
            position,
        })
    }

    fn meta_value(&mut self) -> Result<MetaValue, SyntaxError> {
        match self.next() {
            Token::String(text) => Ok(MetaValue::String(text)),
            Token::Integer(value) => Ok(MetaValue::Integer(value)),
            Token::Identifier(name) => Ok(MetaValue::Identifier(name)),
            Token::LeftBracket => {
                let mut items = Vec::new();
                while self.peek() != &Token::RightBracket {
                    if !items.is_empty() {
                        self.expect(Token::Comma, ", between list items")?;
                        if self.peek() == &Token::RightBracket {
                            break;
                        }
                    }
                    items.push(self.meta_value()?);
                }
                self.next();
                Ok(MetaValue::List(items))
            }
            other => {
                self.index -= 1;
                self.error(format!(
                    "expected a metadata value, found {}",
                    describe(&other)
                ))
            }
        }
    }

    fn clause(&mut self) -> Result<Clause, SyntaxError> {
        let head = self.atom()?;
        let mut body = Vec::new();
        if self.peek() == &Token::Implies {
            self.next();
            body = self.literals()?;
        }
        self.expect(Token::Dot, ". at the end of the clause")?;
        Ok(Clause { head, body })
    }

    fn literals(&mut self) -> Result<Vec<Literal>, SyntaxError> {
        let mut literals = vec![self.literal()?];
        while self.peek() == &Token::Comma {
            self.next();
            literals.push(self.literal()?);
        }
        Ok(literals)
    }

    fn literal(&mut self) -> Result<Literal, SyntaxError> {
        let position = self.position();
        match (self.peek().clone(), self.peek_at(1).clone()) {
            (Token::Identifier(word), Token::Identifier(_)) if word == "not" => {
                self.next();
                Ok(Literal::Negative(self.atom()?))
            }
            (Token::Identifier(word), Token::LeftParen) if word == "count" => {
                if self.depth >= MAX_NESTING {
                    return self.error(format!("counts nest more than {MAX_NESTING} deep"));
                }
                self.next();
                self.next();
                let mut variables = Vec::new();
                loop {
                    match self.next() {
                        Token::Variable(name) => variables.push(name),
                        other => {
                            self.index -= 1;
                            return self.error(format!(
                                "expected a variable to count, found {}",
                                describe(&other)
                            ));
                        }
                    }
                    if self.peek() == &Token::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Token::Semicolon, "; after the counted variables")?;
                self.depth += 1;
                let body = self.literals();
                self.depth -= 1;
                let body = body?;
                self.expect(Token::RightParen, ") after the count")?;
                let Token::Compare(op) = self.next() else {
                    self.index -= 1;
                    return self.error("expected a comparison after the count");
                };
                let bound = self.term()?;
                Ok(Literal::Count {
                    variables,
                    body,
                    op,
                    bound,
                    position,
                })
            }
            (Token::Identifier(_), Token::LeftParen) => Ok(Literal::Positive(self.atom()?)),
            _ => {
                let left = self.term()?;
                let Token::Compare(op) = self.next() else {
                    self.index -= 1;
                    return self.error(format!(
                        "expected a comparison, found {}",
                        describe(self.peek())
                    ));
                };
                let right = self.term()?;
                Ok(Literal::Compare {
                    left,
                    op,
                    right,
                    position,
                })
            }
        }
    }

    fn atom(&mut self) -> Result<Atom, SyntaxError> {
        let position = self.position();
        let predicate = self.identifier("a predicate")?;
        self.expect(Token::LeftParen, "( after the predicate")?;
        let mut terms = Vec::new();
        while self.peek() != &Token::RightParen {
            if !terms.is_empty() {
                self.expect(Token::Comma, ", between terms")?;
            }
            terms.push(self.term()?);
        }
        self.next();
        let mut sources = Vec::new();
        if matches!(self.peek(), Token::Identifier(word) if word == "from") {
            self.next();
            if self.peek() == &Token::LeftBracket {
                self.next();
                loop {
                    sources.push(self.identifier("a source")?);
                    if self.peek() == &Token::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Token::RightBracket, "] after the sources")?;
            } else {
                sources.push(self.identifier("a source")?);
            }
            sources.sort();
            sources.dedup();
        }
        Ok(Atom {
            predicate,
            terms,
            sources,
            position,
        })
    }

    fn term(&mut self) -> Result<Term, SyntaxError> {
        match self.peek().clone() {
            Token::Variable(name) => {
                self.next();
                Ok(Term::Variable(name))
            }
            Token::Underscore => {
                self.next();
                Ok(Term::Wildcard)
            }
            Token::Integer(value) => {
                self.next();
                Ok(Term::Integer(value))
            }
            Token::String(text) => {
                self.next();
                Ok(Term::String(text))
            }
            Token::Identifier(_) => Ok(Term::Name(self.name()?)),
            other => self.error(format!("expected a term, found {}", describe(&other))),
        }
    }
}

fn describe(token: &Token) -> String {
    match token {
        Token::Identifier(name) => format!("{name:?}"),
        Token::Variable(name) => format!("variable {name}"),
        Token::Underscore => "_".into(),
        Token::Integer(value) => value.to_string(),
        Token::String(text) => format!("string {text:?}"),
        Token::LeftParen => "(".into(),
        Token::RightParen => ")".into(),
        Token::LeftBrace => "{".into(),
        Token::RightBrace => "}".into(),
        Token::LeftBracket => "[".into(),
        Token::RightBracket => "]".into(),
        Token::Comma => ",".into(),
        Token::Semicolon => ";".into(),
        Token::Dot => ".".into(),
        Token::Implies => ":-".into(),
        Token::Compare(op) => op.to_string(),
        Token::End => "the end of the file".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_design_document_example() {
        let text = r#"
rule host.process.download_and_execute {
  meta {
    name    = "download a file and run it"
    attack  = ["T1105"]
    authors = ["example"]
    scope   = function
  }

  match(F) :-
    within(Read, F),
    call_api(Read, "wininet.dll", "InternetReadFile"),
    capability(core.host.process.create, Create),
    not tail_call(Read),
    count(S; within(S, F), insn(S, "xor")) >= 0x10,
    Read != Create.
}
"#;
        let file = parse(text).unwrap();
        assert_eq!(file.rules.len(), 1);
        let rule = &file.rules[0];
        assert_eq!(rule.name, "host.process.download_and_execute");
        assert_eq!(
            rule.meta("scope"),
            Some(&MetaValue::Identifier("function".into()))
        );
        assert_eq!(rule.meta("attack").unwrap().strings(), ["T1105"]);
        let clause = &rule.clauses[0];
        assert_eq!(clause.head.predicate, "match");
        assert_eq!(clause.body.len(), 6);
        assert!(matches!(&clause.body[2], Literal::Positive(atom)
            if atom.terms[0] == Term::Name("core.host.process.create".into())));
        assert!(matches!(&clause.body[3], Literal::Negative(_)));
        assert!(
            matches!(&clause.body[4], Literal::Count { variables, op: Comparison::Ge, bound: Term::Integer(16), .. } if variables == &["S"])
        );
        assert!(matches!(
            &clause.body[5],
            Literal::Compare {
                op: Comparison::Ne,
                ..
            }
        ));
    }

    #[test]
    fn parses_helpers_facts_and_values() {
        let file =
            parse("# A helper.\nbig(F) :- function(F).\nzero(0).\nneg(-1, \"a\\\"b\\u{41}\").")
                .unwrap();
        assert_eq!(file.clauses.len(), 3);
        assert!(file.clauses[1].body.is_empty());
        assert_eq!(
            file.clauses[2].head.terms,
            [Term::Integer(u64::MAX), Term::String("a\"bA".into())]
        );
    }

    #[test]
    fn reports_errors_with_positions() {
        for (text, expected) in [
            (
                "match(F) :- f(F)",
                "1:17: expected . at the end of the clause",
            ),
            (
                "rule a { meta { name = } }",
                "1:24: expected a metadata value",
            ),
            ("p(X) :- q(X), .", "1:15: expected a term"),
            ("p(\"open", "1:3: unfinished string"),
            ("p(X) :- X ~ 1.", "1:11: unexpected character"),
            (
                "rule a {\n  match(X) :- f(X).\n",
                "3:1: expected } at the end of the rule",
            ),
            ("p(0xzz).", "1:3: bad number"),
            (
                "rule a { meta { name = \"a\" name = \"b\" } }",
                "metadata key name appears twice",
            ),
            (
                "p(X) :- count(1; q(X)) > 1.",
                "expected a variable to count",
            ),
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    #[test]
    fn rejects_bad_unicode_escapes() {
        for text in [
            r#"x("\u}")."#,
            r#"x("\uX41}")."#,
            r#"x("\u{zz}")."#,
            r#"x("\u{41")."#,
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.message.contains("escape"), "{text}: {error}");
        }
        let file = parse(r#"x("\u{41}b")."#).unwrap();
        assert_eq!(file.clauses[0].head.terms[0], Term::String("Ab".into()));
    }

    #[test]
    fn limits_how_deep_counts_nest() {
        let nested = |depth: usize| {
            let mut text = String::new();
            for _ in 0..depth {
                text.push_str("count(X; ");
            }
            text.push_str("f(X)");
            for _ in 0..depth {
                text.push_str(") > 0");
            }
            text
        };
        assert!(parse_query(&nested(MAX_NESTING)).is_ok());
        let error = parse_query(&nested(MAX_NESTING + 1)).unwrap_err();
        assert!(error.message.contains("nest"), "{error}");
        // Far deeper input fails the same way instead of overflowing the
        // stack.
        assert!(parse_query(&nested(100_000)).is_err());
    }
}
