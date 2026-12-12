//! port.rs — Rust port of the dual-stack pure logic (run-600).
//! Mirrors kernel/src/user.rs (v4mapped / v6_bind_addr /
//! v6_peer_addr / sockaddr_in6 / parse_sockaddr_in6) and the
//! independent C reference ports/dual-stack/ref.c, speaking the
//! same driver protocol so diff.py can replay one corpus over
//! both. No dependencies; build with:
//!   rustc -O -o port port.rs
//! Unit tests: rustc --test -o port-test port.rs && ./port-test

use std::io::{self, BufRead};

const IN6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// ::ffff:a.b.c.d -> Some(a.b.c.d); anything else -> None.
fn v4mapped(a: &[u8; 16]) -> Option<[u8; 4]> {
    if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
        Some([a[12], a[13], a[14], a[15]])
    } else {
        None
    }
}

/// a.b.c.d -> ::ffff:a.b.c.d. (Kernel-helper mirror; exercised
/// by the unit tests, not by the driver protocol.)
#[allow(dead_code)]
fn v4mapped_of(ip: [u8; 4]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[10] = 0xff;
    a[11] = 0xff;
    a[12..16].copy_from_slice(&ip);
    a
}

/// 0=mapped, 1=any (::), 2=loopback (::1), 3=pure-v6.
/// The v4 output carries the mapped/loopback address when any.
fn v6_class(a: &[u8; 16]) -> (u8, [u8; 4]) {
    if *a == [0u8; 16] {
        (1, [0; 4])
    } else if *a == IN6_LOOPBACK {
        (2, [127, 0, 0, 1])
    } else if let Some(v4) = v4mapped(a) {
        (0, v4)
    } else {
        (3, [0; 4])
    }
}

/// Ok(v4) / Err(99 EADDRNOTAVAIL) / Err(101 ENETUNREACH).
fn resolve(a: &[u8; 16], v6only: bool) -> Result<[u8; 4], u8> {
    match v6_class(a) {
        (0, v4) => {
            if v6only {
                Err(99)
            } else {
                Ok(v4)
            }
        }
        (2, v4) => Ok(v4),
        (1, _) => Err(99),
        _ => Err(101),
    }
}

fn sockaddr_in6(port: u16, ip: [u8; 16]) -> [u8; 28] {
    let mut s = [0u8; 28];
    s[0..2].copy_from_slice(&10u16.to_ne_bytes());
    s[2..4].copy_from_slice(&port.to_be_bytes());
    s[8..24].copy_from_slice(&ip);
    s
}

fn parse_sockaddr_in6(s: &[u8; 28]) -> Option<(u16, [u8; 16])> {
    if u16::from_ne_bytes([s[0], s[1]]) != 10 {
        return None;
    }
    let port = u16::from_be_bytes([s[2], s[3]]);
    let mut ip = [0u8; 16];
    ip.copy_from_slice(&s[8..24]);
    Some((port, ip))
}

fn hex_to_bytes(s: &str, out: &mut [u8]) -> bool {
    if s.len() != out.len() * 2 {
        return false;
    }
    let b = s.as_bytes();
    for i in 0..out.len() {
        let h = (b[2 * i] as char).to_digit(16);
        let l = (b[2 * i + 1] as char).to_digit(16);
        match (h, l) {
            (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
            _ => return false,
        }
    }
    true
}

fn hex_of(p: &[u8]) -> String {
    p.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let mut it = line.split_whitespace();
        let op = match it.next() {
            Some(o) => o,
            None => continue,
        };
        match op {
            "CLASS" => {
                let mut a = [0u8; 16];
                let h = it.next().unwrap_or("");
                if !hex_to_bytes(h, &mut a) {
                    println!("CLASS BAD");
                    continue;
                }
                match v6_class(&a) {
                    (0, v4) => println!("CLASS MAPPED {}.{}.{}.{}", v4[0], v4[1], v4[2], v4[3]),
                    (1, _) => println!("CLASS ANY"),
                    (2, _) => println!("CLASS LOOPBACK 127.0.0.1"),
                    _ => println!("CLASS PURE"),
                }
            }
            "RESOLVE" => {
                let mut a = [0u8; 16];
                let h = it.next().unwrap_or("");
                let vo: u32 = it.next().unwrap_or("0").parse().unwrap_or(0);
                if !hex_to_bytes(h, &mut a) {
                    println!("RESOLVE BAD");
                    continue;
                }
                match resolve(&a, vo != 0) {
                    Ok(v4) => println!("RESOLVE OK {}.{}.{}.{}", v4[0], v4[1], v4[2], v4[3]),
                    Err(99) => println!("RESOLVE EADDRNOTAVAIL"),
                    Err(_) => println!("RESOLVE ENETUNREACH"),
                }
            }
            "BUILD" => {
                let port: u16 = it.next().unwrap_or("0").parse().unwrap_or(0);
                let mut a = [0u8; 16];
                let h = it.next().unwrap_or("");
                if !hex_to_bytes(h, &mut a) {
                    println!("BUILD BAD");
                    continue;
                }
                println!("BUILD {}", hex_of(&sockaddr_in6(port, a)));
            }
            "PARSE" => {
                let mut s = [0u8; 28];
                let h = it.next().unwrap_or("");
                if !hex_to_bytes(h, &mut s) {
                    println!("PARSE BAD");
                    continue;
                }
                match parse_sockaddr_in6(&s) {
                    Some((port, a)) => println!("PARSE OK {} {}", port, hex_of(&a)),
                    None => println!("PARSE EINVAL"),
                }
            }
            _ => println!("UNKNOWN"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_roundtrip() {
        let ip = [10, 0, 2, 15];
        assert_eq!(v4mapped(&v4mapped_of(ip)), Some(ip));
        assert_eq!(v4mapped(&[0u8; 16]), None);
        assert_eq!(v4mapped(&IN6_LOOPBACK), None);
    }

    #[test]
    fn resolve_table() {
        let m = v4mapped_of([127, 0, 0, 1]);
        assert_eq!(resolve(&m, false), Ok([127, 0, 0, 1]));
        assert_eq!(resolve(&m, true), Err(99));
        assert_eq!(resolve(&IN6_LOOPBACK, true), Ok([127, 0, 0, 1]));
        assert_eq!(resolve(&[0u8; 16], false), Err(99));
        let pure = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(resolve(&pure, false), Err(101));
    }

    #[test]
    fn sockaddr_build_parse() {
        let a = v4mapped_of([1, 2, 3, 4]);
        let s = sockaddr_in6(19101, a);
        assert_eq!(parse_sockaddr_in6(&s), Some((19101, a)));
        let mut bad = s;
        bad[0] = 2;
        assert_eq!(parse_sockaddr_in6(&bad), None);
    }
}
