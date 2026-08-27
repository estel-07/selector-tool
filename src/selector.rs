//! Signature canonicalization, selector derivation and a collision index.

use std::collections::HashMap;
use std::fmt;

use crate::keccak::keccak256;

/// Problems reported while reading a signature.
#[derive(Debug, PartialEq, Eq)]
pub enum SelectorError {
    Empty,
    MissingParentheses,
    InvalidName(String),
    InvalidType(String),
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectorError::Empty => write!(f, "signature is empty"),
            SelectorError::MissingParentheses => {
                write!(f, "signature needs a name followed by (types)")
            }
            SelectorError::InvalidName(name) => write!(f, "invalid function name: {name}"),
            SelectorError::InvalidType(ty) => write!(f, "invalid argument type: {ty}"),
        }
    }
}

fn validate_name(name: &str) -> Result<(), SelectorError> {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' || first == '$' => {}
        _ => return Err(SelectorError::InvalidName(name.to_string())),
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return Err(SelectorError::InvalidName(name.to_string()));
        }
    }
    Ok(())
}

fn validate_type(ty: &str) -> Result<(), SelectorError> {
    if ty.is_empty() {
        return Err(SelectorError::InvalidType(ty.to_string()));
    }
    for c in ty.chars() {
        if !(c.is_ascii_alphanumeric() || matches!(c, '[' | ']' | '(' | ')')) {
            return Err(SelectorError::InvalidType(ty.to_string()));
        }
    }
    Ok(())
}

/// Trims whitespace and rebuilds `name(type,type)` with no spaces.
pub fn canonicalize(signature: &str) -> Result<String, SelectorError> {
    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return Err(SelectorError::Empty);
    }
    let open = trimmed.find('(').ok_or(SelectorError::MissingParentheses)?;
    if !trimmed.ends_with(')') {
        return Err(SelectorError::MissingParentheses);
    }

    let name = &trimmed[..open];
    validate_name(name)?;

    let inner = &trimmed[open + 1..trimmed.len() - 1];
    let mut types = Vec::new();
    if !inner.trim().is_empty() {
        for part in inner.split(',') {
            let ty = part.trim();
            validate_type(ty)?;
            types.push(ty);
        }
    }

    Ok(format!("{}({})", name, types.join(",")))
}

/// Hashes the canonical form and keeps the first four bytes.
pub fn compute(canonical: &str) -> [u8; 4] {
    let digest = keccak256(canonical.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Renders a selector as `0x` plus eight lowercase hex digits.
pub fn hex_selector(selector: &[u8; 4]) -> String {
    let mut out = String::with_capacity(10);
    out.push_str("0x");
    for byte in selector {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One canonical signature and the selector it hashes to.
#[derive(Debug, Clone)]
pub struct Record {
    pub canonical: String,
    pub selector: [u8; 4],
}

/// Keeps every record in input order and indexes them by selector.
#[derive(Debug, Default)]
pub struct SelectorIndex {
    records: Vec<Record>,
    by_selector: HashMap<[u8; 4], Vec<usize>>,
}

impl SelectorIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, signature: &str) -> Result<[u8; 4], SelectorError> {
        let canonical = canonicalize(signature)?;
        let selector = compute(&canonical);
        let position = self.records.len();
        self.by_selector.entry(selector).or_default().push(position);
        self.records.push(Record { canonical, selector });
        Ok(selector)
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Selectors that map to more than one signature, sorted by selector.
    pub fn collisions(&self) -> Vec<([u8; 4], Vec<&str>)> {
        let mut found: Vec<([u8; 4], Vec<&str>)> = self
            .by_selector
            .iter()
            .filter(|(_, positions)| positions.len() > 1)
            .map(|(selector, positions)| {
                let names = positions
                    .iter()
                    .map(|&position| self.records[position].canonical.as_str())
                    .collect();
                (*selector, names)
            })
            .collect();
        found.sort_by(|left, right| left.0.cmp(&right.0));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::{canonicalize, compute, hex_selector, SelectorError, SelectorIndex};

    #[test]
    fn transfer_selector_matches_known_value() {
        assert_eq!(
            hex_selector(&compute("transfer(address,uint256)")),
            "0xa9059cbb"
        );
    }

    #[test]
    fn whitespace_inside_signatures_is_stripped() {
        let canonical = canonicalize(" transfer( address , uint256 ) ").unwrap();
        assert_eq!(canonical, "transfer(address,uint256)");
    }

    #[test]
    fn empty_argument_list_is_allowed() {
        assert_eq!(canonicalize("totalSupply()").unwrap(), "totalSupply()");
    }

    #[test]
    fn missing_parentheses_is_rejected() {
        assert_eq!(canonicalize("transfer"), Err(SelectorError::MissingParentheses));
    }

    #[test]
    fn index_keeps_insertion_order_and_reports_no_collisions() {
        let mut index = SelectorIndex::new();
        index.insert("transfer(address,uint256)").unwrap();
        index.insert("balanceOf(address)").unwrap();
        assert_eq!(index.len(), 2);
        assert_eq!(index.records()[0].canonical, "transfer(address,uint256)");
        assert!(index.collisions().is_empty());
    }
}
