use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use std::env;
use std::fs;
use std::process;

const IL2CPP_MAGIC: u32 = 0xFAB11BAF;
const IL2CPP_VERSION: u32 = 31;
const HEADER_SIZE: usize = 256;

#[inline(always)]
fn decrypt_metadata(encrypted: &[u8], key_bytes: &[u8; 32]) -> Option<Vec<u8>> {
    if encrypted.len() < 28 {
        return None;
    }

    let nonce = Nonce::from_slice(&encrypted[..12]);
    let ciphertext = &encrypted[12..];

    let key = Key::<Aes256Gcm>::from_slice(key_bytes);
    let cipher = Aes256Gcm::new(key);

    cipher.decrypt(nonce, ciphertext).ok()
}

#[inline(always)]
fn read_u32(data: &[u8], i: usize) -> u32 {
    let b = &data[i * 4..i * 4 + 4];
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn write_u32(out: &mut [u8], idx: usize, val: u32) {
    let start = idx * 4;
    out[start..start + 4].copy_from_slice(&val.to_le_bytes());
}

fn reconstruct_header(decrypted: &[u8]) -> [u8; HEADER_SIZE] {
    let raw = decrypted;

    let mut hdr = [0u8; HEADER_SIZE];

    let mut set = |h: usize, v: u32| {
        write_u32(&mut hdr, h, v);
    };

    set(0, IL2CPP_MAGIC);
    set(1, IL2CPP_VERSION);

    const MAP: &[(usize, usize)] = &[
        (3, 28), (5, 21), (7, 6), (9, 18), (11, 1),
        (13, 27), (15, 11), (17, 15), (19, 8), (21, 2),
        (23, 12), (25, 30), (27, 19), (29, 26), (31, 20),
        (33, 5), (35, 24), (37, 22), (39, 4), (41, 13),
        (43, 25), (45, 16), (47, 9), (49, 23), (51, 17),
        (53, 14), (55, 3), (57, 0), (59, 29), (61, 10),
        (63, 7),
    ];

    for &(h, r) in MAP {
        set(h, read_u32(raw, r));
    }

    let mut off = 124u32;

    set(28, off);

    macro_rules! push_off {
        ($h:expr, $sz:expr) => {{
            off += $sz;
            set($h, off);
        }};
    }

    push_off!(30, read_u32(raw, 26));
    push_off!(32, read_u32(raw, 20));
    push_off!(34, read_u32(raw, 5));
    push_off!(2,  read_u32(raw, 24));

    off += read_u32(raw, 28);
    set(24, off);

    push_off!(60, read_u32(raw, 30));
    push_off!(52, read_u32(raw, 10));
    push_off!(36, read_u32(raw, 14));

    let string_off = off + read_u32(raw, 22);
    set(4, string_off);

    off = string_off;

    push_off!(22, read_u32(raw, 21));
    push_off!(50, read_u32(raw, 12));
    push_off!(8,  read_u32(raw, 17));
    push_off!(10, read_u32(raw, 18));
    push_off!(62, read_u32(raw, 1));
    push_off!(46, read_u32(raw, 7));
    push_off!(40, read_u32(raw, 9));
    push_off!(18, read_u32(raw, 13));
    push_off!(38, read_u32(raw, 8));

    let field_off = off + read_u32(raw, 4);
    set(6, field_off);

    off = field_off + read_u32(raw, 6);
    set(48, off);

    push_off!(58, read_u32(raw, 23));
    push_off!(42, read_u32(raw, 29));
    push_off!(54, read_u32(raw, 25));
    push_off!(12, read_u32(raw, 3));

    off += read_u32(raw, 27);
    set(20, off);

    push_off!(14, read_u32(raw, 2));
    push_off!(56, read_u32(raw, 11));

    let param_off = off + read_u32(raw, 0);
    set(16, param_off);

    off = param_off + read_u32(raw, 15);
    set(26, off);

    push_off!(44, read_u32(raw, 19));

    hdr
}

fn parse_key(hex: &str) -> Result<[u8; 32], String> {
    let hex = hex.trim();

    if hex.len() != 64 {
        return Err("Key must be 64 hex chars (32 bytes)".into());
    }

    let mut key = [0u8; 32];

    for i in 0..32 {
        let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Invalid hex in key")?;
        key[i] = byte;
    }

    Ok(key)
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 3 {
        eprintln!("Usage: <hex_key> <input> [output]");
        process::exit(1);
    }

    let key_str = &args[1];
    let input = &args[2];
    let output = args.get(3).map(String::as_str).unwrap_or("global-metadata.dat");

    let key = parse_key(key_str).expect("invalid key");

    let file = fs::read(input).expect("read failed");

    let magic = read_u32(&file, 0);
    let size = read_u32(&file, 1) as usize;

    if magic == IL2CPP_MAGIC {
        fs::write(output, &file).unwrap();
        return;
    }

    let encrypted = &file[8..8 + size];

    let decrypted = decrypt_metadata(encrypted, &key)
        .expect("decrypt failed");

    let header = reconstruct_header(&decrypted);

    let mut out = Vec::with_capacity(decrypted.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&decrypted[HEADER_SIZE..]);

    fs::write(output, out).unwrap();
}