//! A small, dependency-free Keccak-256 implementation.
//!
//! Only the pieces needed to hash function signatures live here: the
//! Keccak-f[1600] permutation and a sponge with a 136-byte rate.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets indexed by `x + 5 * y`.
const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

const RATE: usize = 136;

fn keccak_f1600(state: &mut [u64; 25]) {
    for round in ROUND_CONSTANTS.iter() {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut lanes = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let source = x + 5 * y;
                let target = y + 5 * ((2 * x + 3 * y) % 5);
                lanes[target] = state[source].rotate_left(ROTATIONS[source]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let current = lanes[x + 5 * y];
                let next = lanes[(x + 1) % 5 + 5 * y];
                let after = lanes[(x + 2) % 5 + 5 * y];
                state[x + 5 * y] = current ^ ((!next) & after);
            }
        }

        state[0] ^= round;
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
        let mut word = [0u8; 8];
        word.copy_from_slice(bytes);
        *lane ^= u64::from_le_bytes(word);
    }
}

/// Hashes `input` with Keccak-256 (the pre-SHA3 padding used by Ethereum).
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut blocks = input.chunks_exact(RATE);
    for block in &mut blocks {
        absorb(&mut state, block);
        keccak_f1600(&mut state);
    }

    let rest = blocks.remainder();
    let mut tail = [0u8; RATE];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] ^= 0x01;
    tail[RATE - 1] ^= 0x80;
    absorb(&mut state, &tail);
    keccak_f1600(&mut state);

    let mut digest = [0u8; 32];
    for (index, chunk) in digest.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[index].to_le_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::keccak256;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn empty_input_matches_known_vector() {
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn input_longer_than_one_block_is_deterministic() {
        let input = vec![0x61u8; 200];
        assert_eq!(keccak256(&input), keccak256(&input));
        assert_ne!(keccak256(&input), keccak256(&input[..199]));
    }
}
