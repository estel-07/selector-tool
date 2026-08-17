# selector-tool

A small Rust tool that turns Solidity function signatures into four-byte
selectors. The Keccak-256 permutation lives in `src/keccak.rs`, so there is no
crate dependency and nothing leaves the machine.

I wrote this while learning how the first four bytes of a contract call are
produced. These notes are the parts I had to keep re-reading.

## What it does

- `canonicalize` trims the signature, checks the name and argument types, and
  rebuilds it as `name(type,type)`.
- `compute` hashes the canonical form with Keccak-256 and keeps the first four
  bytes.
- `SelectorIndex` keeps every record in input order and adds a `HashMap` from
  selector to record positions, so collision checks are a lookup instead of a
  nested loop.

## Usage

```
cargo run --quiet -- 'transfer(address,uint256)'
0xa9059cbb  transfer(address,uint256)
```

`--stdin` reads one signature per line and skips blank lines and `#` comments.
`--collisions` prints only the selectors that map to more than one signature,
plus a summary line.

```
cargo run --quiet -- --collisions < signatures.txt
```

## Edge cases I hit

- Keccak padding is `0x01 ... 0x80`. SHA3-256 uses `0x06`, and mixing them up
  gives a wrong selector with no error.
- Empty argument lists are legal: `totalSupply()` hashes as `totalSupply()`.
- A selector collision is reported, not rejected; the exit code stays 0.

## Tests

```
cargo test
```

Unit tests sit next to the modules they cover: the empty-string Keccak vector,
the known `transfer` selector, canonicalization rules, and the index order.
