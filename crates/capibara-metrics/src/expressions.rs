//! Expression simplification with e-graphs, and the expression
//! simplification ratio.
//!
//! Obfuscators replace simple arithmetic with mixed boolean-arithmetic
//! (MBA) expressions that compute the same value: `x + y` becomes
//! `(x ^ y) + 2 * (x & y)`, and those rewrites nest. Capibara puts the
//! expression that computes a value into an e-graph, a data structure that
//! holds many equivalent expressions at once, applies rewrite rules that
//! hold for machine integers until no rule adds anything new or a limit
//! stops it, and extracts the smallest equivalent expression. The ratio of
//! the sizes before and after is the expression simplification ratio: close
//! to 1 for ordinary code, and high for code whose arithmetic was encoded.
//!
//! The expressions are the slices of the values that leave a function's
//! arithmetic: branch conditions, call arguments, stored values, and
//! returned values. Only expressions that mix arithmetic and bitwise
//! operations go into the e-graph, since the rules are for those.
//!
//! The rules hold in arithmetic modulo 2^n. Every operation carries its
//! width as its first child, a number, so that constants fold at the right
//! width. Equality saturation runs with limits on iterations and nodes, not
//! time, so the result is the same in every run.

use std::collections::HashSet;

use capibara_interp::{Node, Slice, SliceLimits};
use capibara_ir::{LanguageInfo, Opcode, Operand, Ssa};
use capibara_loader::Image;
use capibara_platform::Location;
use egg::{
    Analysis, AstSize, DidMerge, EGraph, Extractor, Id, Language, RecExpr, Rewrite, Runner, Symbol,
    rewrite,
};
use serde::{Deserialize, Serialize};

mod language {
    // The variants are documented on the enum: define_language! doesn't
    // carry documentation onto them.
    #![allow(missing_docs)]

    use egg::{Id, Symbol, define_language};

    define_language! {
        /// Bit-vector expressions. Each operation's first child is its width
        /// in bits, as a number. Numbers are constants, inputs are values
        /// from outside the expression, and opaque nodes are operations
        /// that the rules don't cover, by name.
        pub enum BitVector {
            "+" = Add([Id; 3]),
            "-" = Sub([Id; 3]),
            "*" = Mul([Id; 3]),
            "&" = And([Id; 3]),
            "|" = Or([Id; 3]),
            "^" = Xor([Id; 3]),
            "<<" = Shl([Id; 3]),
            "~" = Not([Id; 2]),
            "neg" = Neg([Id; 2]),
            Number(u64),
            Input(Symbol),
            Opaque(Symbol, Vec<Id>),
        }
    }
}

pub use language::BitVector;

/// Folds operations on constants, at the width of each operation.
#[derive(Default)]
pub struct Folding;

pub(crate) fn mask(width: u64) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

impl Analysis<BitVector> for Folding {
    type Data = Option<u64>;

    fn make(egraph: &mut EGraph<BitVector, Folding>, node: &BitVector, _: Id) -> Option<u64> {
        let value = |id: &Id| egraph[*id].data;
        let binary = |children: &[Id; 3], operation: fn(u64, u64, u64) -> u64| {
            let width = value(&children[0])?;
            let (a, b) = (value(&children[1])?, value(&children[2])?);
            Some(operation(a, b, width) & mask(width))
        };
        match node {
            BitVector::Number(number) => Some(*number),
            BitVector::Add(children) => binary(children, |a, b, _| a.wrapping_add(b)),
            BitVector::Sub(children) => binary(children, |a, b, _| a.wrapping_sub(b)),
            BitVector::Mul(children) => binary(children, |a, b, _| a.wrapping_mul(b)),
            BitVector::And(children) => binary(children, |a, b, _| a & b),
            BitVector::Or(children) => binary(children, |a, b, _| a | b),
            BitVector::Xor(children) => binary(children, |a, b, _| a ^ b),
            BitVector::Shl(children) => {
                binary(children, |a, b, width| if b >= width { 0 } else { a << b })
            }
            BitVector::Not([width, a]) => {
                let width = value(width)?;
                Some(!value(a)? & mask(width))
            }
            BitVector::Neg([width, a]) => {
                let width = value(width)?;
                Some(value(a)?.wrapping_neg() & mask(width))
            }
            // A zero extension keeps the number, and the low part of a
            // value keeps its low bits. Other opaque operations don't fold.
            BitVector::Opaque(name, children) => match (name.as_str(), children.as_slice()) {
                ("INT_ZEXT", [_, a]) => value(a),
                ("LOW", [width, a]) => Some(value(a)? & mask(value(width)?)),
                _ => None,
            },
            BitVector::Input(_) => None,
        }
    }

    fn merge(&mut self, to: &mut Option<u64>, from: Option<u64>) -> DidMerge {
        egg::merge_option(to, from, |a, b| {
            debug_assert_eq!(*a, b, "two constants in one class");
            DidMerge(false, false)
        })
    }

    fn modify(egraph: &mut EGraph<BitVector, Folding>, id: Id) {
        // A class with a known value gets the number itself, which is the
        // smallest expression.
        if let Some(value) = egraph[id].data {
            let number = egraph.add(BitVector::Number(value));
            egraph.union(id, number);
        }
    }
}

/// The rewrite rules: algebraic identities of machine integers, and the
/// identities that MBA encodings use, in the direction that undoes them.
pub fn rules() -> Vec<Rewrite<BitVector, Folding>> {
    let mut rules: Vec<Rewrite<BitVector, Folding>> = vec![
        // Commutativity and associativity.
        rewrite!("add-commute"; "(+ ?w ?a ?b)" => "(+ ?w ?b ?a)"),
        rewrite!("mul-commute"; "(* ?w ?a ?b)" => "(* ?w ?b ?a)"),
        rewrite!("and-commute"; "(& ?w ?a ?b)" => "(& ?w ?b ?a)"),
        rewrite!("or-commute"; "(| ?w ?a ?b)" => "(| ?w ?b ?a)"),
        rewrite!("xor-commute"; "(^ ?w ?a ?b)" => "(^ ?w ?b ?a)"),
        rewrite!("add-associate"; "(+ ?w (+ ?w ?a ?b) ?c)" => "(+ ?w ?a (+ ?w ?b ?c))"),
        rewrite!("mul-associate"; "(* ?w (* ?w ?a ?b) ?c)" => "(* ?w ?a (* ?w ?b ?c))"),
        rewrite!("and-associate"; "(& ?w (& ?w ?a ?b) ?c)" => "(& ?w ?a (& ?w ?b ?c))"),
        rewrite!("or-associate"; "(| ?w (| ?w ?a ?b) ?c)" => "(| ?w ?a (| ?w ?b ?c))"),
        rewrite!("xor-associate"; "(^ ?w (^ ?w ?a ?b) ?c)" => "(^ ?w ?a (^ ?w ?b ?c))"),
        // Identities.
        rewrite!("add-zero"; "(+ ?w ?a 0)" => "?a"),
        rewrite!("mul-one"; "(* ?w ?a 1)" => "?a"),
        rewrite!("mul-zero"; "(* ?w ?a 0)" => "0"),
        rewrite!("and-zero"; "(& ?w ?a 0)" => "0"),
        rewrite!("or-zero"; "(| ?w ?a 0)" => "?a"),
        rewrite!("xor-zero"; "(^ ?w ?a 0)" => "?a"),
        rewrite!("xor-self"; "(^ ?w ?a ?a)" => "0"),
        rewrite!("and-self"; "(& ?w ?a ?a)" => "?a"),
        rewrite!("or-self"; "(| ?w ?a ?a)" => "?a"),
        rewrite!("sub-self"; "(- ?w ?a ?a)" => "0"),
        rewrite!("sub-zero"; "(- ?w ?a 0)" => "?a"),
        rewrite!("not-not"; "(~ ?w (~ ?w ?a))" => "?a"),
        rewrite!("neg-neg"; "(neg ?w (neg ?w ?a))" => "?a"),
        rewrite!("and-or-absorb"; "(& ?w ?a (| ?w ?a ?b))" => "?a"),
        rewrite!("or-and-absorb"; "(| ?w ?a (& ?w ?a ?b))" => "?a"),
        rewrite!("and-not-self"; "(& ?w ?a (~ ?w ?a))" => "0"),
        rewrite!("add-neg-self"; "(+ ?w ?a (neg ?w ?a))" => "0"),
        rewrite!("sub-as-add"; "(- ?w ?a ?b)" => "(+ ?w ?a (neg ?w ?b))"),
        rewrite!("add-neg-as-sub"; "(+ ?w ?a (neg ?w ?b))" => "(- ?w ?a ?b)"),
        rewrite!("neg-as-not"; "(neg ?w ?a)" => "(+ ?w (~ ?w ?a) 1)"),
        rewrite!("not-as-neg"; "(+ ?w (~ ?w ?a) 1)" => "(neg ?w ?a)"),
        rewrite!("not-as-sub"; "(~ ?w ?a)" => "(- ?w (neg ?w ?a) 1)"),
        rewrite!("double"; "(+ ?w ?a ?a)" => "(* ?w 2 ?a)"),
        rewrite!("shift-one"; "(<< ?w ?a 1)" => "(* ?w 2 ?a)"),
        rewrite!("distribute"; "(* ?w ?k (+ ?w ?a ?b))" => "(+ ?w (* ?w ?k ?a) (* ?w ?k ?b))"),
        rewrite!("factor"; "(+ ?w (* ?w ?k ?a) (* ?w ?k ?b))" => "(* ?w ?k (+ ?w ?a ?b))"),
        rewrite!("factor-one"; "(+ ?w (* ?w ?k ?a) ?a)" => "(* ?w (+ ?w ?k 1) ?a)"),
        rewrite!("de-morgan-and"; "(~ ?w (& ?w ?a ?b))" => "(| ?w (~ ?w ?a) (~ ?w ?b))"),
        rewrite!("de-morgan-or"; "(~ ?w (| ?w ?a ?b))" => "(& ?w (~ ?w ?a) (~ ?w ?b))"),
        rewrite!("xor-not"; "(^ ?w ?a (~ ?w ?b))" => "(~ ?w (^ ?w ?a ?b))"),
        // MBA identities, which rewrite the encoded form to the plain one.
        rewrite!("mba-add-xor-and"; "(+ ?w (^ ?w ?a ?b) (* ?w 2 (& ?w ?a ?b)))" => "(+ ?w ?a ?b)"),
        rewrite!("mba-add-or-and"; "(+ ?w (| ?w ?a ?b) (& ?w ?a ?b))" => "(+ ?w ?a ?b)"),
        rewrite!("mba-add-or-or"; "(- ?w (* ?w 2 (| ?w ?a ?b)) (^ ?w ?a ?b))" => "(+ ?w ?a ?b)"),
        rewrite!("mba-xor-or-and"; "(- ?w (| ?w ?a ?b) (& ?w ?a ?b))" => "(^ ?w ?a ?b)"),
        rewrite!("mba-or-xor-and"; "(+ ?w (^ ?w ?a ?b) (& ?w ?a ?b))" => "(| ?w ?a ?b)"),
        rewrite!("mba-or-add-and"; "(- ?w (+ ?w ?a ?b) (& ?w ?a ?b))" => "(| ?w ?a ?b)"),
        rewrite!("mba-and-add-or"; "(- ?w (+ ?w ?a ?b) (| ?w ?a ?b))" => "(& ?w ?a ?b)"),
        rewrite!("mba-and-or-xor"; "(- ?w (| ?w ?a ?b) (^ ?w ?a ?b))" => "(& ?w ?a ?b)"),
        rewrite!("mba-sub-xor-and"; "(- ?w (^ ?w ?a ?b) (* ?w 2 (& ?w (~ ?w ?a) ?b)))" => "(- ?w ?a ?b)"),
        rewrite!("mba-sub-and-and"; "(- ?w (& ?w ?a (~ ?w ?b)) (& ?w (~ ?w ?a) ?b))" => "(- ?w ?a ?b)"),
        rewrite!("mba-xor-add-and"; "(- ?w (+ ?w ?a ?b) (* ?w 2 (& ?w ?a ?b)))" => "(^ ?w ?a ?b)"),
        rewrite!("mba-or-and-not"; "(+ ?w (& ?w ?a (~ ?w ?b)) ?b)" => "(| ?w ?a ?b)"),
        rewrite!("mba-and-not-sub"; "(- ?w ?a (& ?w ?a ?b))" => "(& ?w ?a (~ ?w ?b))"),
        rewrite!("mba-or-sub"; "(- ?w (| ?w ?a ?b) ?b)" => "(& ?w ?a (~ ?w ?b))"),
        rewrite!("mba-and-or-not"; "(- ?w (| ?w (~ ?w ?a) ?b) (~ ?w ?a))" => "(& ?w ?a ?b)"),
        rewrite!("mba-sub-and-not-xor"; "(- ?w (* ?w 2 (& ?w ?a (~ ?w ?b))) (^ ?w ?a ?b))" => "(- ?w ?a ?b)"),
        rewrite!("mba-add-xnor-or"; "(+ ?w (+ ?w (^ ?w ?a (~ ?w ?b)) (* ?w 2 (| ?w ?a ?b))) 1)" => "(+ ?w ?a ?b)"),
        rewrite!("mba-add-sub-not"; "(- ?w (- ?w ?a (~ ?w ?b)) 1)" => "(+ ?w ?a ?b)"),
        rewrite!("mba-or-add-not-or"; "(+ ?w (+ ?w (+ ?w ?a ?b) 1) (| ?w (~ ?w ?a) (~ ?w ?b)))" => "(| ?w ?a ?b)"),
        rewrite!("de-morgan-or-not"; "(| ?w (~ ?w ?a) (~ ?w ?b))" => "(~ ?w (& ?w ?a ?b))"),
        rewrite!("de-morgan-and-not"; "(& ?w (~ ?w ?a) (~ ?w ?b))" => "(~ ?w (| ?w ?a ?b))"),
        rewrite!("neg-one-sub"; "(- ?w (neg ?w ?a) 1)" => "(~ ?w ?a)"),
    ];
    // a + b with a = (a & b) + (a & ~b) gives the split that some encodings
    // use.
    rules.push(rewrite!("mba-split"; "(+ ?w (& ?w ?a ?b) (& ?w ?a (~ ?w ?b)))" => "?a"));
    rules
}

/// Limits on simplifying one expression.
#[derive(Clone, Copy, Debug)]
pub struct SimplifyLimits {
    /// The most rounds of rewriting.
    pub iterations: usize,
    /// The most e-nodes in the e-graph.
    pub nodes: usize,
    /// The smallest expression, in operations, worth simplifying.
    pub min_operations: usize,
    /// The most expressions of one function to simplify, in the order of
    /// their uses.
    pub per_function: usize,
}

impl Default for SimplifyLimits {
    fn default() -> SimplifyLimits {
        SimplifyLimits {
            iterations: 10,
            nodes: 10_000,
            min_operations: 6,
            per_function: 128,
        }
    }
}

/// The result of simplifying an expression.
#[derive(Clone, Debug, PartialEq)]
pub struct Simplified {
    /// The operations in the expression before.
    pub before: usize,
    /// The operations in the smallest equivalent expression found.
    pub after: usize,
    /// The number the expression equals for every input, if one was found.
    pub constant: Option<u64>,
    /// The smallest equivalent expression found.
    pub expression: RecExpr<BitVector>,
}

impl Simplified {
    /// The expression simplification ratio: operations before over
    /// operations after, counting one more on each side so that an
    /// expression that simplifies to a constant has a finite ratio.
    pub fn ratio(&self) -> f64 {
        (self.before + 1) as f64 / (self.after + 1) as f64
    }
}

/// Converts a slice into an expression of the e-graph language. Operations
/// that the rules don't cover, such as comparisons, become opaque nodes,
/// which still count as operations. Returns `None` for slices with values
/// wider than eight bytes.
///
/// Compilers for x86-64 do 32-bit arithmetic in 64-bit registers, so
/// slices mix widths: a 32-bit sum is often the low half of a 64-bit
/// addition. The low bits of a sum, product, shift left, or bitwise
/// operation depend only on the low bits of its inputs, so the conversion
/// pushes truncations down to the inputs and constants, and the rules see
/// one width.
pub fn to_expression(slice: &Slice) -> Option<RecExpr<BitVector>> {
    let mut converter = Converter {
        slice,
        expression: RecExpr::default(),
        converted: std::collections::HashMap::new(),
        input_numbers: slice
            .inputs()
            .into_iter()
            .enumerate()
            .map(|(number, index)| (index, number))
            .collect(),
    };
    let width = 8 * slice.nodes.get(slice.root)?.size();
    let root = converter.convert(slice.root, width)?;
    Some(prune(&converter.expression, root))
}

struct Converter<'a> {
    slice: &'a Slice,
    expression: RecExpr<BitVector>,
    /// The node already made for each slice node at each width.
    converted: std::collections::HashMap<(usize, u32), Id>,
    input_numbers: std::collections::HashMap<usize, usize>,
}

impl Converter<'_> {
    fn number(&mut self, value: u64) -> Id {
        self.expression.add(BitVector::Number(value))
    }

    /// Converts the low `width` bits of a slice node.
    fn convert(&mut self, index: usize, width: u32) -> Option<Id> {
        if let Some(&id) = self.converted.get(&(index, width)) {
            return Some(id);
        }
        let node = &self.slice.nodes[index];
        let size = 8 * node.size();
        if size > 64 || width > 64 || width > size {
            return None;
        }
        let id = match node {
            Node::Input { .. } => {
                let number = self.input_numbers[&index];
                self.expression.add(BitVector::Input(Symbol::from(format!(
                    "in{number}:{width}"
                ))))
            }
            Node::Constant { value, .. } => {
                let value = u64::try_from(*value).ok()? & mask(u64::from(width));
                self.number(value)
            }
            Node::Operation {
                opcode,
                inputs: operands,
                ..
            } => self.operation(*opcode, operands, size, width)?,
        };
        self.converted.insert((index, width), id);
        Some(id)
    }

    fn operation(
        &mut self,
        opcode: Opcode,
        operands: &[usize],
        size: u32,
        width: u32,
    ) -> Option<Id> {
        let operand_size = |position: usize| 8 * self.slice.nodes[operands[position]].size();
        let constant = |position: usize| match self.slice.nodes[operands[position]] {
            Node::Constant { value, .. } => u64::try_from(value).ok(),
            _ => None,
        };
        // Operations whose low bits depend only on the low bits of their
        // inputs convert at the width asked for.
        let low = matches!(
            opcode,
            Opcode::IntAdd
                | Opcode::IntSub
                | Opcode::IntMult
                | Opcode::IntAnd
                | Opcode::IntOr
                | Opcode::IntXor
                | Opcode::IntNegate
                | Opcode::Int2Comp
        );
        if low
            && operands
                .iter()
                .enumerate()
                .all(|(position, _)| operand_size(position) == size)
        {
            let w = self.number(u64::from(width));
            let children: Vec<Id> = operands
                .iter()
                .map(|&operand| self.convert(operand, width))
                .collect::<Option<_>>()?;
            let node = match (opcode, children.as_slice()) {
                (Opcode::IntAdd, &[a, b]) => BitVector::Add([w, a, b]),
                (Opcode::IntSub, &[a, b]) => BitVector::Sub([w, a, b]),
                (Opcode::IntMult, &[a, b]) => BitVector::Mul([w, a, b]),
                (Opcode::IntAnd, &[a, b]) => BitVector::And([w, a, b]),
                (Opcode::IntOr, &[a, b]) => BitVector::Or([w, a, b]),
                (Opcode::IntXor, &[a, b]) => BitVector::Xor([w, a, b]),
                (Opcode::IntNegate, &[a]) => BitVector::Not([w, a]),
                (Opcode::Int2Comp, &[a]) => BitVector::Neg([w, a]),
                _ => return None,
            };
            return Some(self.expression.add(node));
        }
        match opcode {
            // A left shift by a constant is a multiplication by a power of
            // two, at any width.
            Opcode::IntLeft if operand_size(0) == size && constant(1).is_some() => {
                let amount = constant(1)?;
                if amount >= u64::from(width) {
                    return Some(self.number(0));
                }
                let w = self.number(u64::from(width));
                let a = self.convert(operands[0], width)?;
                let factor = self.number((1u64 << amount) & mask(u64::from(width)));
                return Some(self.expression.add(BitVector::Mul([w, factor, a])));
            }
            // The low part of a zero or sign extension, or of a value, is
            // the low part of what was extended.
            Opcode::IntZext | Opcode::IntSext if width <= operand_size(0) => {
                return self.convert(operands[0], width);
            }
            Opcode::SubPiece if constant(1) == Some(0) && width <= operand_size(0) => {
                return self.convert(operands[0], width);
            }
            _ => {}
        }
        // Anything else is opaque, at its own width, and then truncated if
        // a narrower width is asked for.
        let w = self.number(u64::from(size));
        let mut children = vec![w];
        for (position, &operand) in operands.iter().enumerate() {
            children.push(self.convert(operand, operand_size(position))?);
        }
        let whole = self
            .expression
            .add(BitVector::Opaque(Symbol::from(opcode.name()), children));
        if width == size {
            return Some(whole);
        }
        let w = self.number(u64::from(width));
        Some(
            self.expression
                .add(BitVector::Opaque(Symbol::from("LOW"), vec![w, whole])),
        )
    }
}

/// Returns the part of an expression that `root` uses, with `root` last.
fn prune(expression: &RecExpr<BitVector>, root: Id) -> RecExpr<BitVector> {
    let nodes = expression.as_ref();
    let mut used = vec![false; nodes.len()];
    used[usize::from(root)] = true;
    for index in (0..nodes.len()).rev() {
        if used[index] {
            for &child in nodes[index].children() {
                used[usize::from(child)] = true;
            }
        }
    }
    let mut mapping: Vec<Option<Id>> = vec![None; nodes.len()];
    let mut pruned = RecExpr::default();
    for (index, node) in nodes.iter().enumerate() {
        if !used[index] {
            continue;
        }
        let renamed = node
            .clone()
            .map_children(|child| mapping[usize::from(child)].expect("children come first"));
        mapping[index] = Some(pruned.add(renamed));
    }
    pruned
}

/// Counts the operations of an expression: every node except numbers and
/// inputs, and except the widths of operations.
pub fn operations(expression: &RecExpr<BitVector>) -> usize {
    expression
        .as_ref()
        .iter()
        .filter(|node| !matches!(node, BitVector::Number(_) | BitVector::Input(_)))
        .count()
}

/// Returns true if an expression mixes arithmetic and bitwise operations,
/// the expressions that MBA encodings produce.
pub fn is_mixed(expression: &RecExpr<BitVector>) -> bool {
    let nodes = expression.as_ref();
    let arithmetic = nodes.iter().any(|node| {
        matches!(
            node,
            BitVector::Add(_) | BitVector::Sub(_) | BitVector::Mul(_) | BitVector::Neg(_)
        )
    });
    let bitwise = nodes.iter().any(|node| {
        matches!(
            node,
            BitVector::And(_) | BitVector::Or(_) | BitVector::Xor(_) | BitVector::Not(_)
        )
    });
    arithmetic && bitwise
}

/// Simplifies an expression with equality saturation and returns the sizes
/// before and after.
pub fn simplify(expression: &RecExpr<BitVector>, limits: &SimplifyLimits) -> Simplified {
    let before = operations(expression);
    // Linear MBA by signatures, then the rules, twice: each can expose
    // structure for the other.
    let mut best = expression.clone();
    let mut constant = None;
    for _ in 0..ROUNDS {
        let linear = crate::linear::simplify_linear(&best);
        let runner = Runner::<BitVector, Folding, ()>::default()
            .with_iter_limit(limits.iterations)
            .with_node_limit(limits.nodes)
            .with_time_limit(std::time::Duration::from_secs(3600))
            .with_expr(&linear)
            .run(&rules());
        let root = runner.roots[0];
        constant = constant.or(runner.egraph[root].data);
        let extractor = Extractor::new(&runner.egraph, AstSize);
        let (_, found) = extractor.find_best(root);
        let found = if operations(&found) <= operations(&linear) {
            found
        } else {
            linear
        };
        if operations(&found) >= operations(&best) {
            break;
        }
        best = found;
    }
    Simplified {
        before,
        after: operations(&best),
        constant,
        expression: best,
    }
}

/// Rounds of simplification.
const ROUNDS: usize = 3;

/// What a simplified expression computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sink {
    /// The condition of a conditional branch.
    Condition,
    /// An argument of a call, by index in the calling convention.
    Argument(usize),
    /// A value that the function stores to memory.
    Store,
    /// The value that the function returns.
    Return,
}

/// The simplification of one expression of a function.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExpressionMetrics {
    /// The function.
    pub function: u64,
    /// The instruction that uses the value: the branch, call, store, or
    /// return.
    pub site: u64,
    /// What the expression computes.
    pub sink: Sink,
    /// The operations before simplification.
    pub before: usize,
    /// The operations after simplification.
    pub after: usize,
    /// The number that the expression equals for every input, if
    /// simplification found one and the expression wasn't a constant
    /// before.
    pub constant: Option<u64>,
    /// The simplified expression, if it is smaller, written in the
    /// e-graph language, and shortened to at most 400 characters.
    pub simplified: Option<String>,
}

impl ExpressionMetrics {
    /// The expression simplification ratio.
    pub fn ratio(&self) -> f64 {
        (self.before + 1) as f64 / (self.after + 1) as f64
    }
}

/// The values of a function in SSA form that leave its arithmetic, with
/// the instructions that use them: branch conditions, call arguments,
/// stored values, and returned values. Each value appears once, for its
/// first use.
fn sinks(image: &Image, language: &LanguageInfo, ssa: &Ssa) -> Vec<(u64, Sink, Operand)> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |site: u64, sink: Sink, operand: Operand| {
        if let Operand::Value { id } = operand
            && seen.insert(id)
        {
            found.push((site, sink, operand));
        }
    };
    let convention =
        capibara_platform::compiler_spec(image.arch, image.format).default_convention();
    let word = u32::from(image.arch.pointer_size());
    let locations: Vec<Location> = (0..8)
        .map(|index| convention.general_argument(index, word))
        .collect();
    for call in &ssa.calls {
        for (index, location) in locations.iter().enumerate() {
            let value = match location {
                Location::Register(name) => {
                    let Some(register) = language.registers.by_name(name) else {
                        continue;
                    };
                    let varnode = register.varnode;
                    call.registers
                        .iter()
                        .find(|(cell, _)| {
                            cell.space == varnode.space && cell.offset == varnode.offset
                        })
                        .map(|(_, id)| *id)
                }
                Location::Stack(offset) => call
                    .stack_slots
                    .iter()
                    .find(|(relative, _, _)| *relative as i64 == *offset as i64)
                    .map(|(_, _, id)| *id),
                _ => None,
            };
            if let Some(id) = value {
                add(call.address, Sink::Argument(index), Operand::Value { id });
            }
        }
    }
    for block in &ssa.blocks {
        for op in &block.ops {
            match (op.opcode, op.inputs.as_slice()) {
                (Opcode::CBranch, [_, condition]) => add(op.address, Sink::Condition, *condition),
                (Opcode::Store, [_, _, value]) => add(op.address, Sink::Store, *value),
                _ => {}
            }
        }
    }
    for record in &ssa.returns {
        if let Some(id) = record.value {
            add(record.address, Sink::Return, Operand::Value { id });
        }
    }
    found
}

/// The longest simplified expression that metrics keep, in characters.
const MAX_TEXT: usize = 400;

/// Returns the text of an expression as egg writes it, cut to [`MAX_TEXT`]
/// and ended with " ..." when longer. The text writes a subexpression once
/// for each use, so it can be exponentially longer than the expression:
/// writing stops as soon as the text is too long.
fn text_of(expression: &RecExpr<BitVector>) -> String {
    let nodes = expression.as_ref();
    let Some(root) = nodes.len().checked_sub(1) else {
        return "()".to_string();
    };
    let mut text = String::new();
    if !write_text(nodes, root, &mut text) {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str(" ...");
    }
    text
}

/// Appends the node at `index` and its children to `text`, as egg's s-expressions
/// do. Returns false once the text is longer than [`MAX_TEXT`].
fn write_text(nodes: &[BitVector], index: usize, text: &mut String) -> bool {
    let node = &nodes[index];
    if !node.is_leaf() {
        text.push('(');
    }
    let op = node.to_string();
    if op.is_empty() || op.contains(['(', ')', ' ', '\t', '{', '}', '%']) {
        text.push('"');
        text.push_str(&op);
        text.push('"');
    } else {
        text.push_str(&op);
    }
    if text.len() > MAX_TEXT {
        return false;
    }
    if !node.is_leaf() {
        for &child in node.children() {
            text.push(' ');
            if !write_text(nodes, usize::from(child), text) {
                return false;
            }
        }
        text.push(')');
    }
    text.len() <= MAX_TEXT
}

/// Simplifies the expressions of a function that mix arithmetic and
/// bitwise operations.
pub fn function_expressions(
    image: &Image,
    language: &LanguageInfo,
    function: u64,
    ssa: &Ssa,
    limits: &SimplifyLimits,
) -> Vec<ExpressionMetrics> {
    let slice_limits = SliceLimits::default();
    let mut results = Vec::new();
    for (site, sink, operand) in sinks(image, language, ssa) {
        let Some(slice) = Slice::build(ssa, image, operand, &slice_limits) else {
            continue;
        };
        if slice.operations() < limits.min_operations {
            continue;
        }
        let Some(expression) = to_expression(&slice) else {
            continue;
        };
        if operations(&expression) < limits.min_operations || !is_mixed(&expression) {
            continue;
        }
        if results.len() >= limits.per_function {
            break;
        }
        let simplified = simplify(&expression, limits);
        let text = (simplified.after < simplified.before).then(|| text_of(&simplified.expression));
        results.push(ExpressionMetrics {
            function,
            site,
            sink,
            before: simplified.before,
            after: simplified.after,
            constant: simplified.constant,
            simplified: text,
        });
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simplified(text: &str) -> Simplified {
        let expression: RecExpr<BitVector> = text.parse().unwrap();
        simplify(&expression, &SimplifyLimits::default())
    }

    /// The text that egg writes, cut as `text_of` cuts it.
    fn egg_text(expression: &RecExpr<BitVector>) -> String {
        let mut text = expression.to_string();
        if text.len() > MAX_TEXT {
            text.truncate(MAX_TEXT);
            text.push_str(" ...");
        }
        text
    }

    #[test]
    fn writes_text_as_egg_does() {
        for text in [
            "x",
            "(+ 32 (^ 32 x y) (* 32 2 (& 32 x y)))",
            "(neg 8 (~ 8 x))",
            "(<< 64 x 3)",
        ] {
            let expression: RecExpr<BitVector> = text.parse().unwrap();
            assert_eq!(text_of(&expression), egg_text(&expression));
        }
        // Longer than the limit: 64 copies of the same sum.
        let mut expression = RecExpr::default();
        let width = expression.add(BitVector::Number(32));
        let mut sum = expression.add(BitVector::Input("x".into()));
        for _ in 0..6 {
            sum = expression.add(BitVector::Add([width, sum, sum]));
        }
        assert!(expression.to_string().len() > MAX_TEXT);
        assert_eq!(text_of(&expression), egg_text(&expression));
    }

    #[test]
    fn cuts_text_of_shared_subexpressions_short() {
        // Each sum uses the one before twice: the whole text would have
        // 2^100 copies of x.
        let mut expression = RecExpr::default();
        let width = expression.add(BitVector::Number(32));
        let mut sum = expression.add(BitVector::Input("x".into()));
        for _ in 0..100 {
            sum = expression.add(BitVector::Add([width, sum, sum]));
        }
        let text = text_of(&expression);
        assert_eq!(text.len(), MAX_TEXT + " ...".len());
        assert!(text.starts_with("(+ 32 (+ 32 (+ 32"));
    }

    #[test]
    fn undoes_mba_encodings() {
        // (x ^ y) + 2 * (x & y) is x + y.
        let result = simplified("(+ 32 (^ 32 x y) (* 32 2 (& 32 x y)))");
        assert_eq!((result.before, result.after), (4, 1));
        // Nested: the encoded sum of an encoded sum.
        let result = simplified(
            "(+ 32 (| 32 (+ 32 (| 32 x y) (& 32 x y)) z) (& 32 (+ 32 (| 32 x y) (& 32 x y)) z))",
        );
        assert_eq!(result.after, 2, "{result:?}");
        // (x | y) - (x & y) is x ^ y.
        assert_eq!(simplified("(- 32 (| 32 x y) (& 32 x y))").after, 1);
    }

    #[test]
    fn folds_constants_at_their_width() {
        // 0xff + 1 wraps to 0 in 8 bits.
        let result = simplified("(+ 8 255 1)");
        assert_eq!(result.constant, Some(0));
        // x - x + 7 is the constant 7 whatever x is.
        let result = simplified("(+ 32 (- 32 x x) 7)");
        assert_eq!((result.constant, result.after), (Some(7), 0));
    }

    #[test]
    fn leaves_plain_code_alone() {
        let result = simplified("(+ 32 (* 32 x 3) y)");
        assert_eq!((result.before, result.after), (2, 2));
        assert!((result.ratio() - 1.0).abs() < 1e-9);
    }
}
