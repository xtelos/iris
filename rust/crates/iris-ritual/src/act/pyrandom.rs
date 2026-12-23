//! `random.Random(seed)` as CPython gives it (MT19937, `init_by_array`, `genrand_res53`): the typing cadence is SEEDED so a take reproduces byte for byte, and the
//! frozen `perform_golden.json` hashes the pauses it produces. Only what `_typing_pace` reads: `random()` and `uniform()`.

const N: usize = 624;
const M: usize = 397;

/// CPython's `random.Random`, seeded with a non-negative integer.
pub struct Random {
    mt: [u32; N],
    index: usize,
}

impl Random {
    /// `random.Random(seed)` for an int seed: the key is the absolute value as little-endian 32-bit words (`[0]` for 0), `init_by_array`.
    #[must_use]
    pub fn new(seed: u64) -> Random {
        let mut key = vec![(seed & 0xffff_ffff) as u32];
        if seed >> 32 != 0 {
            key.push((seed >> 32) as u32);
        }
        Random::from_key(&key)
    }

    /// `random.Random(n)` for an int of any size and sign: CPython seeds from `abs(n)` as little-endian 32-bit words (`[0]` for 0), whatever the sign, so `Random(-3)` is `Random(3)`.
    #[must_use]
    pub fn from_int(n: i128) -> Random {
        let mag = n.unsigned_abs();
        let mut key: Vec<u32> = (0..4).map(|i| (mag >> (32 * i)) as u32).collect();
        while key.len() > 1 && key.last() == Some(&0) {
            key.pop();
        }
        Random::from_key(&key)
    }

    /// `init_by_array(key)`: the seeding every int seed goes through. An empty key is not CPython's (it makes `[0]`), so one is padded.
    #[must_use]
    pub fn from_key(key: &[u32]) -> Random {
        let key: Vec<u32> = if key.is_empty() { vec![0] } else { key.to_vec() };
        let mut r = Random { mt: [0; N], index: N };
        r.init_genrand(19_650_218);
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..N.max(key.len()) {
            let prev = r.mt[i - 1] ^ (r.mt[i - 1] >> 30);
            r.mt[i] = (r.mt[i] ^ prev.wrapping_mul(1_664_525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                r.mt[0] = r.mt[N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..N - 1 {
            let prev = r.mt[i - 1] ^ (r.mt[i - 1] >> 30);
            r.mt[i] = (r.mt[i] ^ prev.wrapping_mul(1_566_083_941)).wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                r.mt[0] = r.mt[N - 1];
                i = 1;
            }
        }
        r.mt[0] = 0x8000_0000;
        r.index = N;
        r
    }

    fn init_genrand(&mut self, s: u32) {
        self.mt[0] = s;
        for i in 1..N {
            let prev = self.mt[i - 1] ^ (self.mt[i - 1] >> 30);
            self.mt[i] = prev.wrapping_mul(1_812_433_253).wrapping_add(i as u32);
        }
    }

    fn twist(&mut self) {
        for k in 0..N {
            let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % N] & 0x7fff_ffff);
            let mut v = self.mt[(k + M) % N] ^ (y >> 1);
            if y & 1 != 0 {
                v ^= 0x9908_b0df;
            }
            self.mt[k] = v;
        }
        self.index = 0;
    }

    fn genrand(&mut self) -> u32 {
        if self.index >= N {
            self.twist();
        }
        let mut y = self.mt[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    /// `random.random()`: a float in [0, 1) with 53 bits.
    pub fn random(&mut self) -> f64 {
        let a = self.genrand() >> 5;
        let b = self.genrand() >> 6;
        (f64::from(a) * 67_108_864.0 + f64::from(b)) / 9_007_199_254_740_992.0
    }

    /// `random.uniform(a, b)`.
    pub fn uniform(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.random()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values read from CPython 3 (`random.Random(0).random()` three times).
    #[test]
    fn seed_zero_is_cpythons() {
        let mut r = Random::new(0);
        assert_eq!(r.random(), 0.844_421_851_525_048_1);
        assert_eq!(r.random(), 0.757_954_402_940_302_5);
        assert_eq!(r.random(), 0.420_571_580_830_845);
        assert_eq!(Random::new(0).uniform(0.7, 1.35), 1.248_874_203_491_281_4);
    }
}
