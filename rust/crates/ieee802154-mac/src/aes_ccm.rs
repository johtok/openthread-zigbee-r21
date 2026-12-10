//! Compact, zero-allocation AES-128, IEEE 802.15.4/Zigbee CCM*, and Zigbee MMO hash.
//! Sized for SAMR21E18A (Cortex-M0+, 32 KB SRAM): ~1.8 KB flash, ~256 B stack.

#[cfg_attr(target_arch = "arm", link_section = ".data.aes")]
static SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Compile-time GF(2^8) xtime lookup table (placed in 0-wait-state SRAM on ARM).
#[cfg_attr(target_arch = "arm", link_section = ".data.aes")]
static XTIME: [u8; 256] = {
    let mut tbl = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let x = i as u8;
        tbl[i] = (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 };
        i += 1;
    }
    tbl
};

/// Pre-expanded AES-128 round keys (11 x 16 = 176 B) so multi-block CCM* expands the key once.
#[derive(Debug, Clone, Copy)]
pub struct Aes128Key {
    rk: [[u8; 16]; 11],
}

impl Aes128Key {
    pub const fn zero() -> Self {
        Self { rk: [[0u8; 16]; 11] }
    }

    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for round in 0..10 {
            let prev = rk[round];
            let mut next = prev;
            next[0] ^= SBOX[prev[13] as usize] ^ RCON[round];
            next[1] ^= SBOX[prev[14] as usize];
            next[2] ^= SBOX[prev[15] as usize];
            next[3] ^= SBOX[prev[12] as usize];
            for i in 4..16 {
                next[i] ^= next[i - 4];
            }
            rk[round + 1] = next;
        }
        Self { rk }
    }

    #[inline(never)]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let rk0 = &self.rk[0];
        for i in 0..16 {
            s[i] ^= rk0[i];
        }

        // Fused SubBytes + ShiftRows + MixColumns + AddRoundKey: reads each state byte once
        // directly from SRAM SBOX into registers, eliminating 2 full state load/store passes/round!
        for round in 0..9 {
            let rkn = &self.rk[round + 1];
            let mut next = [0u8; 16];

            // Column 0: ShiftRows picks (0, 5, 10, 15)
            {
                let a0 = SBOX[s[0] as usize];
                let a1 = SBOX[s[5] as usize];
                let a2 = SBOX[s[10] as usize];
                let a3 = SBOX[s[15] as usize];
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                next[0] = a0 ^ tmp ^ XTIME[(a0 ^ a1) as usize] ^ rkn[0];
                next[1] = a1 ^ tmp ^ XTIME[(a1 ^ a2) as usize] ^ rkn[1];
                next[2] = a2 ^ tmp ^ XTIME[(a2 ^ a3) as usize] ^ rkn[2];
                next[3] = a3 ^ tmp ^ XTIME[(a3 ^ a0) as usize] ^ rkn[3];
            }
            // Column 1: ShiftRows picks (4, 9, 14, 3)
            {
                let a0 = SBOX[s[4] as usize];
                let a1 = SBOX[s[9] as usize];
                let a2 = SBOX[s[14] as usize];
                let a3 = SBOX[s[3] as usize];
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                next[4] = a0 ^ tmp ^ XTIME[(a0 ^ a1) as usize] ^ rkn[4];
                next[5] = a1 ^ tmp ^ XTIME[(a1 ^ a2) as usize] ^ rkn[5];
                next[6] = a2 ^ tmp ^ XTIME[(a2 ^ a3) as usize] ^ rkn[6];
                next[7] = a3 ^ tmp ^ XTIME[(a3 ^ a0) as usize] ^ rkn[7];
            }
            // Column 2: ShiftRows picks (8, 13, 2, 7)
            {
                let a0 = SBOX[s[8] as usize];
                let a1 = SBOX[s[13] as usize];
                let a2 = SBOX[s[2] as usize];
                let a3 = SBOX[s[7] as usize];
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                next[8] = a0 ^ tmp ^ XTIME[(a0 ^ a1) as usize] ^ rkn[8];
                next[9] = a1 ^ tmp ^ XTIME[(a1 ^ a2) as usize] ^ rkn[9];
                next[10] = a2 ^ tmp ^ XTIME[(a2 ^ a3) as usize] ^ rkn[10];
                next[11] = a3 ^ tmp ^ XTIME[(a3 ^ a0) as usize] ^ rkn[11];
            }
            // Column 3: ShiftRows picks (12, 1, 6, 11)
            {
                let a0 = SBOX[s[12] as usize];
                let a1 = SBOX[s[1] as usize];
                let a2 = SBOX[s[6] as usize];
                let a3 = SBOX[s[11] as usize];
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                next[12] = a0 ^ tmp ^ XTIME[(a0 ^ a1) as usize] ^ rkn[12];
                next[13] = a1 ^ tmp ^ XTIME[(a1 ^ a2) as usize] ^ rkn[13];
                next[14] = a2 ^ tmp ^ XTIME[(a2 ^ a3) as usize] ^ rkn[14];
                next[15] = a3 ^ tmp ^ XTIME[(a3 ^ a0) as usize] ^ rkn[15];
            }
            s = next;
        }

        // Final round: fused SubBytes + ShiftRows + AddRoundKey (no MixColumns)
        let rk10 = &self.rk[10];
        [
            SBOX[s[0] as usize] ^ rk10[0],
            SBOX[s[5] as usize] ^ rk10[1],
            SBOX[s[10] as usize] ^ rk10[2],
            SBOX[s[15] as usize] ^ rk10[3],
            SBOX[s[4] as usize] ^ rk10[4],
            SBOX[s[9] as usize] ^ rk10[5],
            SBOX[s[14] as usize] ^ rk10[6],
            SBOX[s[3] as usize] ^ rk10[7],
            SBOX[s[8] as usize] ^ rk10[8],
            SBOX[s[13] as usize] ^ rk10[9],
            SBOX[s[2] as usize] ^ rk10[10],
            SBOX[s[7] as usize] ^ rk10[11],
            SBOX[s[12] as usize] ^ rk10[12],
            SBOX[s[1] as usize] ^ rk10[13],
            SBOX[s[6] as usize] ^ rk10[14],
            SBOX[s[11] as usize] ^ rk10[15],
        ]
    }
}

/// FIPS-197 AES-128 single-block encryption (forward only; CCM* and MMO only need forward AES).
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    Aes128Key::new(key).encrypt_block(block)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcmError {
    InvalidTagLen,
    AuthFailed,
    PayloadTooLong,
}

fn cbc_mac(ek: &Aes128Key, nonce: &[u8; 13], aad: &[u8], payload: &[u8], mic_len: usize) -> [u8; 16] {
    // L = 2 (13-byte nonce), M' = (mic_len - 2) / 2 if mic_len > 0 else 0
    let mut flags: u8 = 0x01; // L' = L - 1 = 1
    if !aad.is_empty() {
        flags |= 0x40;
    }
    if mic_len > 0 {
        flags |= (((mic_len - 2) / 2) as u8) << 3;
    }

    let mut b0 = [0u8; 16];
    b0[0] = flags;
    b0[1..14].copy_from_slice(nonce);
    let plen = payload.len() as u16;
    b0[14] = (plen >> 8) as u8;
    b0[15] = (plen & 0xff) as u8;
    let mut x = ek.encrypt_block(&b0);

    // AAD with 2-byte length prefix (valid for aad.len() < 0xFF00)
    if !aad.is_empty() {
        let alen = aad.len() as u16;
        x[0] ^= (alen >> 8) as u8;
        x[1] ^= (alen & 0xff) as u8;
        let first = aad.len().min(14);
        for i in 0..first {
            x[2 + i] ^= aad[i];
        }
        x = ek.encrypt_block(&x);

        let mut idx = first;
        while idx < aad.len() {
            let take = (aad.len() - idx).min(16);
            for i in 0..take {
                x[i] ^= aad[idx + i];
            }
            x = ek.encrypt_block(&x);
            idx += take;
        }
    }

    // Payload blocks (zero-padded to 16 -> XOR only `take` bytes directly into `x`)
    let mut idx = 0usize;
    while idx < payload.len() {
        let take = (payload.len() - idx).min(16);
        for i in 0..take {
            x[i] ^= payload[idx + i];
        }
        x = ek.encrypt_block(&x);
        idx += take;
    }

    x
}

fn ctr_crypt(ek: &Aes128Key, nonce: &[u8; 13], data: &mut [u8]) {
    let mut a = [0u8; 16];
    a[0] = 0x01; // L' = 1
    a[1..14].copy_from_slice(nonce);
    let mut counter: u16 = 1;
    let mut idx = 0usize;
    while idx < data.len() {
        a[14] = (counter >> 8) as u8;
        a[15] = (counter & 0xff) as u8;
        let s = ek.encrypt_block(&a);
        let take = (data.len() - idx).min(16);
        for i in 0..take {
            data[idx + i] ^= s[i];
        }
        idx += take;
        counter = counter.wrapping_add(1);
    }
}

fn s0_block(ek: &Aes128Key, nonce: &[u8; 13]) -> [u8; 16] {
    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(nonce);
    ek.encrypt_block(&a0)
}

/// IEEE 802.15.4 / Zigbee AES-128-CCM* in-place encryption + MIC using a pre-expanded `Aes128Key`
/// (avoids re-running the 10-round key schedule on every Enh-ACK and packet).
pub fn ccm_star_seal_with_key(
    ek: &Aes128Key,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic_out: &mut [u8],
    encrypt: bool,
) -> Result<(), CcmError> {
    let m = mic_out.len();
    if !matches!(m, 0 | 4 | 8 | 16) {
        return Err(CcmError::InvalidTagLen);
    }
    if payload.len() > u16::MAX as usize {
        return Err(CcmError::PayloadTooLong);
    }

    let tag = cbc_mac(ek, nonce, aad, payload, m);
    if encrypt && !payload.is_empty() {
        ctr_crypt(ek, nonce, payload);
    }
    if m > 0 {
        let s0 = s0_block(ek, nonce);
        for i in 0..m {
            mic_out[i] = tag[i] ^ s0[i];
        }
    }
    Ok(())
}

/// IEEE 802.15.4 / Zigbee AES-128-CCM* in-place encryption + MIC generation.
/// Supports `mic_len` in {0, 4, 8, 16}. If `encrypt == false`, authenticates only (MIC-only levels 1..3).
pub fn ccm_star_seal(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic_out: &mut [u8],
    encrypt: bool,
) -> Result<(), CcmError> {
    let ek = Aes128Key::new(key);
    ccm_star_seal_with_key(&ek, nonce, aad, payload, mic_out, encrypt)
}

/// IEEE 802.15.4 / Zigbee AES-128-CCM* in-place decryption + MIC check using a pre-expanded `Aes128Key`.
pub fn ccm_star_open_with_key(
    ek: &Aes128Key,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    decrypt: bool,
) -> Result<(), CcmError> {
    let m = mic.len();
    if !matches!(m, 0 | 4 | 8 | 16) {
        return Err(CcmError::InvalidTagLen);
    }
    if payload.len() > u16::MAX as usize {
        return Err(CcmError::PayloadTooLong);
    }

    if decrypt && !payload.is_empty() {
        ctr_crypt(ek, nonce, payload);
    }
    if m > 0 {
        let tag = cbc_mac(ek, nonce, aad, payload, m);
        let s0 = s0_block(ek, nonce);
        let mut diff: u8 = 0;
        for i in 0..m {
            diff |= (tag[i] ^ s0[i]) ^ mic[i];
        }
        if diff != 0 {
            // Re-encrypt to avoid leaking unauthenticated plaintext
            if decrypt && !payload.is_empty() {
                ctr_crypt(ek, nonce, payload);
            }
            return Err(CcmError::AuthFailed);
        }
    }
    Ok(())
}

/// IEEE 802.15.4 / Zigbee AES-128-CCM* in-place decryption + constant-time MIC verification.
pub fn ccm_star_open(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    decrypt: bool,
) -> Result<(), CcmError> {
    let ek = Aes128Key::new(key);
    ccm_star_open_with_key(&ek, nonce, aad, payload, mic, decrypt)
}

/// Zigbee Specification Annex B.6 Matyas-Meyer-Oseas (MMO) 128-bit cryptographic hash.
pub fn zigbee_mmo_hash(data: &[u8]) -> [u8; 16] {
    let mut hash = [0u8; 16];
    let mut idx = 0usize;

    // Full 16-byte blocks
    while idx + 16 <= data.len() {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&data[idx..idx + 16]);
        let enc = aes128_encrypt_block(&hash, &blk);
        for i in 0..16 {
            hash[i] = enc[i] ^ blk[i];
        }
        idx += 16;
    }

    // Padding per Zigbee B.6: 0x80 followed by zeros and 16-bit big-endian bit length
    // (For messages < 2^16 bits = 8192 bytes, which covers all Zigbee keys/frames.)
    let rem = data.len() - idx;
    let bit_len = (data.len() as u16).wrapping_mul(8);
    let mut blk = [0u8; 16];
    blk[..rem].copy_from_slice(&data[idx..]);
    blk[rem] = 0x80;

    if rem <= 13 {
        blk[14] = (bit_len >> 8) as u8;
        blk[15] = (bit_len & 0xff) as u8;
        let enc = aes128_encrypt_block(&hash, &blk);
        for i in 0..16 {
            hash[i] = enc[i] ^ blk[i];
        }
    } else {
        let enc = aes128_encrypt_block(&hash, &blk);
        for i in 0..16 {
            hash[i] = enc[i] ^ blk[i];
        }
        let mut last = [0u8; 16];
        last[14] = (bit_len >> 8) as u8;
        last[15] = (bit_len & 0xff) as u8;
        let enc2 = aes128_encrypt_block(&hash, &last);
        for i in 0..16 {
            hash[i] = enc2[i] ^ last[i];
        }
    }

    hash
}

/// Zigbee Specification §4.5.3.1 Keyed Hash Function for Message Authentication (HMAC-MMO).
/// Used to derive Key-Transport Key (tag = 0x00) and Key-Load Key (tag = 0x02) from TCLK,
/// and for Verify-Key / Confirm-Key digests.
pub fn zigbee_keyed_hash(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut inner_buf = [0u8; 128];
    let mut outer_buf = [0u8; 32];
    debug_assert!(16 + msg.len() <= inner_buf.len());

    for i in 0..16 {
        inner_buf[i] = key[i] ^ 0x36;
        outer_buf[i] = key[i] ^ 0x5c;
    }
    let take = msg.len().min(inner_buf.len() - 16);
    inner_buf[16..16 + take].copy_from_slice(&msg[..take]);
    let inner_hash = zigbee_mmo_hash(&inner_buf[..16 + take]);

    outer_buf[16..32].copy_from_slice(&inner_hash);
    zigbee_mmo_hash(&outer_buf)
}

/// Derive Zigbee Key-Transport Key from Trust Center Link Key: HMAC-MMO(key, [0x00]).
pub fn zigbee_transport_key(link_key: &[u8; 16]) -> [u8; 16] {
    zigbee_keyed_hash(link_key, &[0x00])
}
