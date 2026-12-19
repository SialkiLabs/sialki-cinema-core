//! CPython compatible MT19937, private to deterministic voice sampling.

use std::collections::BTreeSet;

const N: usize = 624;
const M: usize = 397;

pub(super) struct VoiceRandom {
    state: [u32; N],
    index: usize,
}

impl VoiceRandom {
    pub(super) fn new(seed: u64) -> Self {
        let mut key = vec![seed as u32];
        let high = (seed >> 32) as u32;
        if high != 0 {
            key.push(high);
        }
        let mut random = VoiceRandom {
            state: [0; N],
            index: N,
        };
        random.state[0] = 19650218;
        for index in 1..N {
            let prior = random.state[index - 1];
            random.state[index] = 1812433253u32
                .wrapping_mul(prior ^ (prior >> 30))
                .wrapping_add(index as u32);
        }
        let mut index = 1usize;
        let mut key_index = 0usize;
        for _ in 0..N.max(key.len()) {
            let prior = random.state[index - 1];
            random.state[index] = (random.state[index]
                ^ (prior ^ (prior >> 30)).wrapping_mul(1664525))
            .wrapping_add(key[key_index])
            .wrapping_add(key_index as u32);
            index += 1;
            key_index += 1;
            if index >= N {
                random.state[0] = random.state[N - 1];
                index = 1;
            }
            if key_index >= key.len() {
                key_index = 0;
            }
        }
        for _ in 1..N {
            let prior = random.state[index - 1];
            random.state[index] = (random.state[index]
                ^ (prior ^ (prior >> 30)).wrapping_mul(1566083941))
            .wrapping_sub(index as u32);
            index += 1;
            if index >= N {
                random.state[0] = random.state[N - 1];
                index = 1;
            }
        }
        random.state[0] = 0x80000000;
        random
    }

    fn twist(&mut self) {
        for index in 0..N {
            let value =
                (self.state[index] & 0x80000000) | (self.state[(index + 1) % N] & 0x7fffffff);
            let matrix = if value & 1 == 1 { 0x9908b0df } else { 0 };
            self.state[index] = self.state[(index + M) % N] ^ (value >> 1) ^ matrix;
        }
        self.index = 0;
    }

    pub(super) fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            self.twist();
        }
        let mut value = self.state[self.index];
        self.index += 1;
        value ^= value >> 11;
        value ^= (value << 7) & 0x9d2c5680;
        value ^= (value << 15) & 0xefc60000;
        value ^= value >> 18;
        value
    }

    pub(super) fn getrandbits(&mut self, bits: u32) -> Option<u64> {
        if bits > 64 {
            return None;
        }
        if bits == 0 {
            return Some(0);
        }
        if bits <= 32 {
            return Some(u64::from(self.next_u32() >> (32 - bits)));
        }
        let low = u64::from(self.next_u32());
        let high_bits = bits - 32;
        let high = u64::from(self.next_u32() >> (32 - high_bits));
        Some(low | (high << 32))
    }

    pub(super) fn randbelow(&mut self, upper: usize) -> Option<usize> {
        if upper == 0 {
            return None;
        }
        let bits = (usize::BITS - upper.leading_zeros()).max(1);
        loop {
            let value = self.getrandbits(bits)? as usize;
            if value < upper {
                return Some(value);
            }
        }
    }

    pub(super) fn sample<T: Clone>(&mut self, population: &[T], count: usize) -> Option<Vec<T>> {
        let size = population.len();
        if count > size {
            return None;
        }
        let mut set_size = 21usize;
        if count > 5 {
            let target = count.checked_mul(3)?;
            let mut power = 1usize;
            let mut exponent = 0u32;
            while power < target {
                power = power.checked_mul(4)?;
                exponent += 1;
            }
            set_size = set_size.checked_add(4usize.checked_pow(exponent)?)?;
        }
        let mut result = Vec::with_capacity(count);
        if size <= set_size {
            let mut pool = population.to_vec();
            for index in 0..count {
                let selected = self.randbelow(size - index)?;
                result.push(pool[selected].clone());
                let last = size - index - 1;
                pool[selected] = pool[last].clone();
            }
        } else {
            let mut selected_values = BTreeSet::new();
            for _ in 0..count {
                let mut selected = self.randbelow(size)?;
                while selected_values.contains(&selected) {
                    selected = self.randbelow(size)?;
                }
                selected_values.insert(selected);
                result.push(population[selected].clone());
            }
        }
        Some(result)
    }

    pub(super) fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let Some(selected) = self.randbelow(index + 1) else {
                return;
            };
            values.swap(index, selected);
        }
    }

    #[cfg(test)]
    pub(super) fn random(&mut self) -> f64 {
        let high = u64::from(self.next_u32() >> 5);
        let low = u64::from(self.next_u32() >> 6);
        (high as f64 * 67108864.0 + low as f64) / 9007199254740992.0
    }
}

#[cfg(test)]
mod tests {
    use super::VoiceRandom;

    #[test]
    fn seed_words_and_random_outputs_match_cpython() {
        let vectors: [(u64, [u32; 4], u64, f64); 6] = [
            (
                0,
                [3626764237, 1654615998, 3255389356, 3823568514],
                7106521602475165645,
                0.8444218515250481,
            ),
            (
                1,
                [577090037, 2444712010, 3639700191, 3445702192],
                10499958131665514997,
                0.13436424411240122,
            ),
            (
                42,
                [2746317213, 478163327, 107420369, 3184935163],
                2053695854357871005,
                0.6394267984578837,
            ),
            (
                u32::MAX as u64,
                [2728839433, 2661025012, 872737089, 924893097],
                11429015403106846985,
                0.6353574441341173,
            ),
            (
                u32::MAX as u64 + 1,
                [485306839, 1508871100, 1794561286, 4014597330],
                6480552028864852439,
                0.11299430095636409,
            ),
            (
                9007199254740991,
                [404802386, 2407860725, 957238923, 3232321614],
                10341683067602651986,
                0.09425040007102303,
            ),
        ];
        for (seed, words, bits64, random) in vectors {
            let mut rng = VoiceRandom::new(seed);
            assert_eq!(words.map(|_| rng.next_u32()), words, "seed {seed}");
            assert_eq!(VoiceRandom::new(seed).getrandbits(64), Some(bits64));
            assert_eq!(VoiceRandom::new(seed).random().to_bits(), random.to_bits());
        }
    }

    #[test]
    fn getrandbits_and_randbelow_match_cpython() {
        for (bits, expected) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (31, 1373158606),
            (32, 2746317213),
            (33, 2746317213),
            (63, 1026847926404610461),
            (64, 2053695854357871005),
        ] {
            assert_eq!(VoiceRandom::new(42).getrandbits(bits), Some(expected));
        }
        assert_eq!(VoiceRandom::new(42).getrandbits(65), None);
        for (upper, expected) in [
            (1, 0),
            (2, 0),
            (3, 2),
            (10, 1),
            (255, 163),
            (256, 57),
            (1000, 654),
        ] {
            assert_eq!(VoiceRandom::new(42).randbelow(upper), Some(expected));
        }
        assert_eq!(VoiceRandom::new(42).randbelow(0), None);
    }

    #[test]
    fn sample_pool_and_set_paths_match_cpython() {
        for (seed, count, selected, expected) in [
            (42, 10, 10, vec![1, 0, 4, 9, 6, 5, 8, 2, 3, 7]),
            (42, 22, 10, vec![20, 3, 0, 8, 7, 17, 4, 11, 1, 10]),
            (42, 100, 10, vec![81, 14, 3, 94, 35, 31, 28, 17, 13, 86]),
            (
                9007199254740991,
                100,
                10,
                vec![12, 71, 28, 96, 24, 18, 14, 2, 61, 57],
            ),
            (1, 20, 5, vec![4, 18, 2, 8, 3]),
            (1, 20, 6, vec![4, 18, 2, 8, 3, 7]),
        ] {
            let population: Vec<usize> = (0..count).collect();
            assert_eq!(
                VoiceRandom::new(seed).sample(&population, selected),
                Some(expected)
            );
        }
        assert_eq!(VoiceRandom::new(42).sample(&[1, 2], 3), None);
    }

    #[test]
    fn shuffle_matches_cpython() {
        for (seed, expected) in [
            (
                0,
                vec![
                    10, 18, 16, 14, 0, 17, 11, 2, 3, 9, 5, 7, 4, 19, 6, 15, 8, 1, 13, 12,
                ],
            ),
            (
                42,
                vec![
                    19, 5, 14, 4, 9, 13, 15, 18, 6, 12, 17, 10, 1, 11, 2, 16, 7, 8, 0, 3,
                ],
            ),
            (
                u32::MAX as u64 + 1,
                vec![
                    6, 18, 1, 14, 4, 19, 10, 2, 15, 7, 8, 5, 17, 12, 9, 16, 0, 13, 11, 3,
                ],
            ),
        ] {
            let mut values: Vec<usize> = (0..20).collect();
            VoiceRandom::new(seed).shuffle(&mut values);
            assert_eq!(values, expected);
        }
    }
}
