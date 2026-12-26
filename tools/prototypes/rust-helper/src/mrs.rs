use crate::{cidr, provider, Result};
use std::io::{BufReader, Read, Write};

const LIMIT: u64 = 1 << 20;

pub(crate) fn decode(input: &mut dyn Read, w: &mut dyn Write, limit: u64) -> Result<usize> {
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    decoder.window_log_max(23)?;
    let mut reader = BufReader::new(decoder);
    let mut h = [0u8; 21];
    reader.read_exact(&mut h)?;
    if &h[..4] != b"MRS\x01" {
        return Err("expected MRS v1".into());
    }
    match h[4] {
        0 => return Err("domain/geosite MRS cannot be used as an IP-CIDR list".into()),
        1 => (),
        _ => return Err("expected IP-CIDR MRS v1".into()),
    }
    if !(1..=LIMIT).contains(&u64::from_be_bytes(h[5..13].try_into()?)) {
        return Err("invalid MRS rule count".into());
    }
    if h[13..] != [0; 8] {
        return Err("unsupported MRS header extension".into());
    }
    let mut p = [0u8; 9];
    reader.read_exact(&mut p)?;
    let n = u64::from_be_bytes(p[1..].try_into()?);
    if p[0] != 1 || !(1..=LIMIT).contains(&n) {
        return Err("invalid MRS range version or count".into());
    }
    let mut count = 0;
    for i in 0..n {
        let mut r = [0u8; 32];
        reader.read_exact(&mut r)?;
        let (a, b) = r.split_at(16);
        let mapped = |x: &[u8]| x[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255];
        if mapped(a) != mapped(b) || a > b {
            return Err(format!("invalid MRS range {i}").into());
        }
        if !mapped(a) {
            continue;
        }
        let range = (
            u32::from_be_bytes(a[12..].try_into()?),
            u32::from_be_bytes(b[12..].try_into()?),
        );
        cidr::prefixes(range, |ip, bits| {
            count += 1;
            if count > limit {
                return Err("MRS exceeds IPv4 prefix limit".into());
            }
            cidr::write_prefix(w, ip, bits)
        })?;
    }
    if reader.read(&mut [0])? != 0 {
        return Err("unexpected data after MRS ranges".into());
    }
    Ok(count as usize)
}

pub fn parse(input: &mut dyn Read, mode: &str, w: &mut dyn Write) -> Result<()> {
    match mode {
        "ipcidr" => {
            decode(input, w, LIMIT)?;
            Ok(())
        }
        "direct" => {
            let mut data = Vec::new();
            decode(input, &mut data, 32768)?;
            provider::parse(&mut data.as_slice(), "text", "direct", w)
        }
        _ => Err(format!("unsupported MRS behavior {mode:?}").into()),
    }
}

pub fn grouped(input: &mut dyn Read, cache: &mut std::fs::File, w: &mut dyn Write) -> Result<()> {
    use std::io::{BufWriter, Seek};
    let count = {
        let mut out = BufWriter::new(&mut *cache);
        let count = decode(input, &mut out, LIMIT)?;
        out.flush()?;
        count
    };
    // Release the decoder before allocating the sort buffer.
    cache.rewind()?;
    let mut rows = Vec::with_capacity(count);
    crate::rows(BufReader::new(cache), 65536, |line| {
        if line.len() >= 19 || rows.len() >= count {
            return Err("unexpected grouped MRS cache row".into());
        }
        let mut row = [0u8; 19];
        row[..line.len()].copy_from_slice(line.as_bytes());
        row[line.len()] = b'\n';
        rows.push(row);
        Ok(())
    })?;
    if rows.len() != count {
        return Err("incomplete grouped MRS cache".into());
    }
    rows.sort_unstable();
    rows.dedup();
    for row in rows {
        w.write_all(&row[..=row.iter().position(|&b| b == b'\n').unwrap()])?
    }
    Ok(())
}
