//! winnowgate: provenance-tracking firewall for AI-agent tool calls.
//!
//! Every tool result that passes through the gate is fingerprinted with
//! winnowing and labelled (confidentiality x integrity). Every outbound tool
//! call is checked: if its arguments contain enough of a labelled result to
//! break the policy (secret data leaving, or untrusted data steering a
//! recipient/URL/path), the call is blocked before it executes.

pub mod eval;
pub mod label;
pub mod normalize;
pub mod policy;
pub mod proxy;
pub mod store;
pub mod winnow;

pub use label::{Confidentiality, Integrity, Label};
pub use policy::{Policy, Violation};
pub use store::{Hit, StoreConfig, TaintStore};
pub use winnow::Params;
