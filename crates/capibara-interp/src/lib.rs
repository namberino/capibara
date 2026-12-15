//! Interprets p-code with concrete and symbolic values, finds execution
//! witnesses, decides the verdicts on matches, emulates functions in a
//! model of the process for normalization, and runs abstract
//! interpretation over functions in SSA form.
//!
//! The interpreter is generic over the kind of value it computes, so the
//! symbolic search for a witness and its concrete replay share one
//! definition of every p-code operation.

mod absint;
mod bitblast;
mod emulate;
mod machine;
mod replay;
mod search;
mod simd;
mod slice;
pub mod smt_log;
mod ssa_tools;
mod system;
mod value;
mod verdict;

pub use absint::{
    Analysis, AnalysisLimits, Branch, BranchOutcomes, Condition, Outcome, Relation,
    analyze_branches, find_branches, recover_condition,
};
pub use bitblast::{Circuit, FALSE, TRUE};
pub use emulate::{
    ApiCall, CallOutcome, Emulation, EmulationLimits, Emulator, End, RecoveredString, SlotWrite,
    StringKind,
};
pub use machine::{Driver, Exit, Machine, Stop};
pub use replay::{Replay, replay};
pub use search::{
    ChainStep, Context, FreeValue, Limits, Search, Target, Witness, block_paths, find_witness,
};
pub use slice::{InputKind, Node, Slice, SliceLimits};
pub use system::{FoundBy, Module, System, library_key, model_format};
pub use value::{Concrete, Domain, MAX_CONCRETE, Numbers, Terms};
pub use verdict::{Reachability, Verdict, decide};
