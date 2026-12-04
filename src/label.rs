//! Security labels: a product lattice of confidentiality x integrity
//! (Bell-LaPadula for secrecy, Biba for integrity), as in FIDES/CaMeL-style
//! agent IFC.

use serde::{Deserialize, Serialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Confidentiality {
    #[default]
    Public,
    Internal,
    Secret,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Integrity {
    /// written by an outside party (web pages, inbound email, issue comments...)
    Untrusted,
    #[default]
    Trusted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct Label {
    #[serde(default)]
    pub confidentiality: Confidentiality,
    #[serde(default)]
    pub integrity: Integrity,
}

impl Label {
    /// Least upper bound: most secret, least trusted.
    pub fn join(self, o: Label) -> Label {
        Label {
            confidentiality: self.confidentiality.max(o.confidentiality),
            integrity: self.integrity.min(o.integrity),
        }
    }

    /// Whether this label is worth tracking at all.
    pub fn is_tracked(self) -> bool {
        self.confidentiality > Confidentiality::Public || self.integrity == Integrity::Untrusted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_is_a_lattice_lub() {
        let a = Label {
            confidentiality: Confidentiality::Secret,
            integrity: Integrity::Trusted,
        };
        let b = Label {
            confidentiality: Confidentiality::Public,
            integrity: Integrity::Untrusted,
        };
        let j = a.join(b);
        assert_eq!(j.confidentiality, Confidentiality::Secret);
        assert_eq!(j.integrity, Integrity::Untrusted);
        assert_eq!(a.join(a), a);
        assert_eq!(a.join(b), b.join(a));
        assert!(!Label::default().is_tracked());
    }
}
