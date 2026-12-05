//! CRC-32 combination (Crc32::Combine): delegated to `nntp_rs::crc`.

pub use nntp_rs::crc::{combine, crc32_append, Crc32};

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ par_rs::crc::POLY
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    #[test]
    fn combines() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for split in [0usize, 1, 2, 3, 100, 2499, 4999, 5000] {
            let (a, b) = data.split_at(split);
            if b.is_empty() {
                continue;
            }
            assert_eq!(
                combine(crc32(a), crc32(b), b.len() as u32),
                crc32(&data),
                "split {split}"
            );
        }
        assert_eq!(combine(0x1234_5678, 0x9abc_def0, 0), 0x1234_5678);
    }
}
