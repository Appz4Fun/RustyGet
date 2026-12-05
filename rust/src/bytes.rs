//! Pure-Rust byte searches (delegated to `nntp_rs::bytes`).

pub use nntp_rs::bytes::{find, find_byte};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_as_a_scan() {
        let naive = |h: &[u8], n: &[u8]| {
            if n.is_empty() {
                Some(0)
            } else {
                h.windows(n.len()).position(|w| w == n)
            }
        };
        let mut state = 0x2545f4914f6cdd1du64;
        for _ in 0..50_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let hay: Vec<u8> = (0..state % 40)
                .map(|i| b"ab<\0"[((state >> (i % 60)) % 4) as usize])
                .collect();
            let needle: Vec<u8> = (0..(state >> 8) % 5)
                .map(|i| b"ab<\0"[((state >> (i * 3 + 7)) % 4) as usize])
                .collect();
            assert_eq!(find(&hay, &needle), naive(&hay, &needle));
            assert_eq!(find_byte(&hay, b'<'), hay.iter().position(|&b| b == b'<'));
            assert_eq!(find_byte(&hay, 0), hay.iter().position(|&b| b == 0));
        }
    }
}
