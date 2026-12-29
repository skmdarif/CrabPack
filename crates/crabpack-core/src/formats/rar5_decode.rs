use crate::error::{CrabError, CrabResult};
use std::collections::VecDeque;

const NC: usize = 306;
const DC: usize = 64;
const DCB: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;
const HUFF_TABLE_SIZE_MAX: usize = NC + DCB + LDC + RC;

const MAX_QUICK_BITS: usize = 10;

#[derive(Clone, Default)]
struct HuffTable {
    max_num: usize,
    decode_len: [u32; 16],
    decode_pos: [u32; 16],
    decode_num: Vec<u16>,
    quick_bits: usize,
    quick_len: Vec<u8>,
    quick_num: Vec<u16>,
}

impl HuffTable {
    fn build(lengths: &[u8], max_num: usize) -> CrabResult<Self> {
        let mut len_count = [0u32; 16];
        for &len in &lengths[..max_num] {
            let l = (len & 0x0f) as usize;
            if l < 16 {
                len_count[l] += 1;
            }
        }
        len_count[0] = 0;

        let quick_bits = if max_num >= NC { MAX_QUICK_BITS } else { 7 };
        let quick_size = 1usize << quick_bits;
        let mut tbl = HuffTable {
            max_num,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            decode_num: vec![0; max_num],
            quick_bits,
            quick_len: vec![0; quick_size],
            quick_num: vec![0; quick_size],
        };

        let mut upper_limit: u32 = 0;
        let mut tmp_pos = [0u32; 16];
        for i in 1..16 {
            upper_limit = upper_limit.saturating_add(len_count[i]);
            let left_aligned = upper_limit << (16 - i);
            upper_limit <<= 1;
            tbl.decode_len[i] = left_aligned;
            tbl.decode_pos[i] = tbl.decode_pos[i - 1] + len_count[i - 1];
            tmp_pos[i] = tbl.decode_pos[i];
        }

        for (sym, &len) in lengths[..max_num].iter().enumerate() {
            let l = (len & 0x0f) as usize;
            if l != 0 {
                let pos = tmp_pos[l] as usize;
                if pos < tbl.decode_num.len() {
                    tbl.decode_num[pos] = sym as u16;
                }
                tmp_pos[l] += 1;
            }
        }

        let mut cur_bit_length = 1usize;
        for code in 0..quick_size {
            let bit_field = (code as u32) << (16 - quick_bits);
            while cur_bit_length < 15 && bit_field >= tbl.decode_len[cur_bit_length] {
                cur_bit_length += 1;
            }
            tbl.quick_len[code] = cur_bit_length as u8;

            let mut dist = bit_field.wrapping_sub(tbl.decode_len[cur_bit_length - 1]);
            dist >>= 16 - cur_bit_length;
            let pos = tbl.decode_pos[cur_bit_length].wrapping_add(dist) as usize;
            tbl.quick_num[code] = if pos < max_num {
                tbl.decode_num[pos]
            } else {
                0
            };
        }

        Ok(tbl)
    }

    #[inline(always)]
    fn decode(&self, br: &mut BitReader<'_>) -> CrabResult<u16> {
        let bit_field = br.peek16();
        if (bit_field as u32) < self.decode_len[self.quick_bits] {
            let code = (bit_field >> (16 - self.quick_bits)) as usize;
            br.consume(self.quick_len[code] as usize)?;
            return Ok(self.quick_num[code]);
        }

        let mut bits = 15usize;
        for i in (self.quick_bits + 1)..15 {
            if (bit_field as u32) < self.decode_len[i] {
                bits = i;
                break;
            }
        }

        br.consume(bits)?;
        let mut dist = (bit_field as u32).wrapping_sub(self.decode_len[bits - 1]);
        dist >>= 16 - bits;
        let pos = self.decode_pos[bits].wrapping_add(dist) as usize;
        Ok(if pos < self.max_num {
            self.decode_num[pos]
        } else {
            0
        })
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[inline(always)]
    fn total_bits(&self) -> usize {
        self.data.len() * 8
    }

    #[inline(always)]
    fn peek16(&self) -> u16 {
        let byte_idx = self.bit_pos >> 3;
        let bit_off = self.bit_pos & 7;
        let b0 = *self.data.get(byte_idx).unwrap_or(&0) as u32;
        let b1 = *self.data.get(byte_idx + 1).unwrap_or(&0) as u32;
        let b2 = *self.data.get(byte_idx + 2).unwrap_or(&0) as u32;
        let val = (b0 << 16) | (b1 << 8) | b2;
        ((val >> (8 - bit_off)) & 0xffff) as u16
    }

    #[inline(always)]
    fn get_bits(&mut self, mut n: usize) -> CrabResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_pos + n > self.total_bits() {
            return Err(CrabError::Corrupt("RAR5 unexpected end of bitstream".into()));
        }
        if n <= 16 {
            let val = (self.peek16() >> (16 - n)) as u32;
            self.bit_pos += n;
            return Ok(val);
        }
        let mut acc = 0u32;
        while n > 0 {
            let take = n.min(16);
            let chunk = (self.peek16() >> (16 - take)) as u32;
            self.bit_pos += take;
            acc = (acc << take) | chunk;
            n -= take;
        }
        Ok(acc)
    }

    #[inline(always)]
    fn consume(&mut self, n: usize) -> CrabResult<()> {
        if self.bit_pos + n > self.total_bits() {
            return Err(CrabError::Corrupt("RAR5 unexpected end of bitstream".into()));
        }
        self.bit_pos += n;
        Ok(())
    }

    fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }
}

#[derive(Clone, Debug)]
enum FilterKind {
    Delta { channels: usize },
    E8,
    E8E9,
    Arm,
}

#[derive(Clone, Debug)]
struct ActiveFilter {
    block_start: u64,
    block_length: usize,
    kind: FilterKind,
}

struct BlockHeader {
    block_bit_size: usize,
    table_present: bool,
    last_block_in_file: bool,
}

fn read_block_header(br: &mut BitReader<'_>) -> CrabResult<BlockHeader> {
    br.align_byte();
    let byte_pos = br.bit_pos >> 3;
    if byte_pos + 3 > br.data.len() {
        return Err(CrabError::Corrupt("RAR5 truncated block header".into()));
    }

    let flags = br.get_bits(8)? as u8;
    let saved_cksum = br.get_bits(8)? as u8;

    let byte_count = (((flags >> 3) & 3) + 1) as usize;
    if byte_count == 4 {
        return Err(CrabError::Corrupt("RAR5 invalid block byte count".into()));
    }

    let mut block_size = 0usize;
    let mut calc_cksum = 0x5Au8 ^ flags;
    for i in 0..byte_count {
        let b = br.get_bits(8)? as u8;
        calc_cksum ^= b;
        block_size |= (b as usize) << (i * 8);
    }

    if calc_cksum != saved_cksum {
        return Err(CrabError::Corrupt(format!(
            "RAR5 block header checksum mismatch (got {calc_cksum:#x}, expected {saved_cksum:#x})"
        )));
    }

    let hdr_bits = 16 + byte_count * 8;
    let bits_in_last_byte = ((flags & 7) as usize) + 1;
    // BlockSize is the total byte size of header (minus alignment) + body,
    // actually in UnRAR RAR5: ReadBuf uses bit sizes relative to block header start:
    // BlockBitSize = BlockSize * 8 + bits_in_last_byte - 8 (from end of block header? Let's match UnRAR!)
    // In UnRAR unpack50block.cpp:
    // HeaderSize = 2 + ByteCount; BlockSize includes content AFTER header, wait:
    // UnRAR: BlockHeader.BlockSize = ...; BlockSize += (BlockFlags & 7) + 1 in bits?
    // Wait: UnRAR unpack50block.cpp:
    // BlockHeader.BlockBitSize = (BlockSize - 1) * 8 + (BlockFlags & 7) + 1
    // relative to the END of the block header (start of Huffman tables/data)!
    let _ = hdr_bits;
    if block_size == 0 {
        return Err(CrabError::Corrupt("RAR5 zero block size".into()));
    }
    let block_bit_size = (block_size - 1) * 8 + bits_in_last_byte;
    Ok(BlockHeader {
        block_bit_size,
        table_present: (flags & 0x80) != 0,
        last_block_in_file: (flags & 0x40) != 0,
    })
}

fn read_tables(br: &mut BitReader<'_>, extra_dist: bool) -> CrabResult<(HuffTable, HuffTable, HuffTable, HuffTable)> {
    let mut bit_length = [0u8; BC];
    let mut i = 0usize;
    while i < BC {
        let len = br.get_bits(4)? as u8;
        if len == 15 {
            let zero_count = br.get_bits(4)? as usize;
            if zero_count == 0 {
                bit_length[i] = 15;
                i += 1;
            } else {
                let count = (zero_count + 2).min(BC - i);
                for _ in 0..count {
                    bit_length[i] = 0;
                    i += 1;
                }
            }
        } else {
            bit_length[i] = len;
            i += 1;
        }
    }

    let bd = HuffTable::build(&bit_length, BC)?;
    let dc = if extra_dist { DCB } else { DC };
    let table_size = NC + dc + LDC + RC;
    let mut table = vec![0u8; HUFF_TABLE_SIZE_MAX];

    let mut idx = 0usize;
    while idx < table_size {
        let num = bd.decode(br)? as usize;
        if num < 16 {
            table[idx] = num as u8;
            idx += 1;
        } else if num < 18 {
            if idx == 0 {
                return Err(CrabError::Corrupt("RAR5 Huffman repeat at index 0".into()));
            }
            let n = if num == 16 {
                br.get_bits(3)? as usize + 3
            } else {
                br.get_bits(7)? as usize + 11
            };
            let prev = table[idx - 1];
            let end = (idx + n).min(table_size);
            table[idx..end].fill(prev);
            idx = end;
        } else {
            let n = if num == 18 {
                br.get_bits(3)? as usize + 3
            } else {
                br.get_bits(7)? as usize + 11
            };
            let end = (idx + n).min(table_size);
            table[idx..end].fill(0);
            idx = end;
        }
    }

    let ld = HuffTable::build(&table[0..NC], NC)?;
    let dd = HuffTable::build(&table[NC..NC + dc], dc)?;
    let ldd = HuffTable::build(&table[NC + dc..NC + dc + LDC], LDC)?;
    let rd = HuffTable::build(&table[NC + dc + LDC..table_size], RC)?;
    Ok((ld, dd, ldd, rd))
}

#[inline(always)]
fn slot_to_length(br: &mut BitReader<'_>, slot: usize) -> CrabResult<usize> {
    if slot < 8 {
        Ok(2 + slot)
    } else {
        let lbits = (slot >> 2) - 1;
        let base = (4 | (slot & 3)) << lbits;
        let extra = br.get_bits(lbits)? as usize;
        Ok(2 + base + extra)
    }
}

fn read_filter_data(br: &mut BitReader<'_>) -> CrabResult<u32> {
    let byte_count = (br.get_bits(2)? as usize) + 1;
    let mut val = 0u32;
    for i in 0..byte_count {
        val |= br.get_bits(8)? << (i * 8);
    }
    Ok(val)
}

fn read_filter(br: &mut BitReader<'_>, stream_pos: u64) -> CrabResult<ActiveFilter> {
    let start_rel = read_filter_data(br)? as u64;
    let length = read_filter_data(br)? as usize;
    if length > 0x40_0000 {
        return Err(CrabError::Corrupt(format!("RAR5 filter length too large: {length}")));
    }
    let ftype = br.get_bits(3)?;
    let kind = match ftype {
        0 => {
            let channels = br.get_bits(5)? as usize + 1;
            FilterKind::Delta { channels }
        }
        1 => FilterKind::E8,
        2 => FilterKind::E8E9,
        3 => FilterKind::Arm,
        other => {
            return Err(CrabError::Unsupported(format!(
                "RAR5 unsupported filter type {other}"
            )));
        }
    };
    Ok(ActiveFilter {
        block_start: stream_pos.saturating_add(start_rel),
        block_length: length,
        kind,
    })
}

fn apply_filter(kind: &FilterKind, src: &[u8], file_offset: u64) -> Vec<u8> {
    let size = src.len();
    match *kind {
        FilterKind::Delta { channels } => {
            let mut dst = vec![0u8; size];
            let mut src_pos = 0usize;
            for ch in 0..channels {
                let mut prev = 0u8;
                let mut dest_pos = ch;
                while dest_pos < size && src_pos < size {
                    prev = prev.wrapping_sub(src[src_pos]);
                    dst[dest_pos] = prev;
                    src_pos += 1;
                    dest_pos += channels;
                }
            }
            dst
        }
        FilterKind::E8 | FilterKind::E8E9 => {
            let mut dst = src.to_vec();
            let handle_e9 = matches!(kind, FilterKind::E8E9);
            const FILE_SIZE: i64 = 0x100_0000;
            let mut cur_pos = 0usize;
            while cur_pos + 5 <= size {
                let b = dst[cur_pos];
                if b == 0xE8 || (handle_e9 && b == 0xE9) {
                    let offset = ((file_offset + cur_pos as u64 + 1) & 0xff_ffff) as i64;
                    let data = i32::from_le_bytes([
                        dst[cur_pos + 1],
                        dst[cur_pos + 2],
                        dst[cur_pos + 3],
                        dst[cur_pos + 4],
                    ]) as i64;
                    let converted = if data < 0 {
                        if data + offset >= 0 {
                            Some((data + FILE_SIZE) as i32)
                        } else {
                            None
                        }
                    } else if data < FILE_SIZE {
                        Some((data - offset) as i32)
                    } else {
                        None
                    };
                    if let Some(v) = converted {
                        dst[cur_pos + 1..cur_pos + 5].copy_from_slice(&v.to_le_bytes());
                    }
                    cur_pos += 5;
                } else {
                    cur_pos += 1;
                }
            }
            dst
        }
        FilterKind::Arm => {
            let mut dst = src.to_vec();
            let mut cur_pos = 0usize;
            while cur_pos + 4 <= size {
                if dst[cur_pos + 3] == 0xEB {
                    let offset = ((dst[cur_pos] as u32)
                        | ((dst[cur_pos + 1] as u32) << 8)
                        | ((dst[cur_pos + 2] as u32) << 16))
                        .wrapping_sub(((file_offset + cur_pos as u64) / 4) as u32);
                    dst[cur_pos] = (offset & 0xff) as u8;
                    dst[cur_pos + 1] = ((offset >> 8) & 0xff) as u8;
                    dst[cur_pos + 2] = ((offset >> 16) & 0xff) as u8;
                }
                cur_pos += 4;
            }
            dst
        }
    }
}

/// Stateful RAR5 decoder supporting solid and non-solid archives + Delta/E8/E8E9/ARM filters.
pub struct Rar5Decoder {
    window: Vec<u8>,
    win_mask: usize,
    unp_ptr: usize,
    stream_pos: u64,
    old_dist: [usize; 4],
    last_length: usize,
    tables: Option<(HuffTable, HuffTable, HuffTable, HuffTable)>,
    filters: VecDeque<ActiveFilter>,
    extra_dist: bool,
}

impl Rar5Decoder {
    pub fn new(dict_size: usize, extra_dist: bool) -> Self {
        let cap = dict_size.max(128 * 1024).next_power_of_two().min(256 * 1024 * 1024);
        Self {
            window: vec![0u8; cap],
            win_mask: cap - 1,
            unp_ptr: 0,
            stream_pos: 0,
            old_dist: [0; 4],
            last_length: 0,
            tables: None,
            filters: VecDeque::new(),
            extra_dist,
        }
    }

    pub fn ensure_window_size(&mut self, dict_size: usize) {
        let want = dict_size.max(128 * 1024).next_power_of_two().min(256 * 1024 * 1024);
        if want > self.window.len() && self.stream_pos == 0 {
            self.window = vec![0u8; want];
            self.win_mask = want - 1;
        }
    }

    pub fn decode_file(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        is_solid: bool,
        mut on_bytes: Option<&mut dyn FnMut(u64)>,
    ) -> CrabResult<Vec<u8>> {
        if !is_solid {
            self.old_dist = [0; 4];
            self.last_length = 0;
            self.tables = None;
            self.filters.clear();
        }

        let target_stream_end = self.stream_pos.saturating_add(unpacked_size);
        let file_start_stream_pos = self.stream_pos;
        let mut br = BitReader::new(packed);
        let mut out = Vec::with_capacity((unpacked_size as usize).min(64 * 1024 * 1024));
        let mut emitted_pos = file_start_stream_pos;
        let mut next_report_pos = file_start_stream_pos.saturating_add(256 * 1024);

        while self.stream_pos < target_stream_end || (!self.filters.is_empty() && emitted_pos < target_stream_end) {
            if self.stream_pos < target_stream_end {
                let hdr = read_block_header(&mut br)?;
                let block_body_start_bit = br.bit_pos;
                let block_end_bit = block_body_start_bit.saturating_add(hdr.block_bit_size);

                if hdr.table_present || self.tables.is_none() {
                    self.tables = Some(read_tables(&mut br, self.extra_dist)?);
                }

                let (ld, dd, ldd, rd) = self.tables.as_ref().unwrap().clone();

                while br.bit_pos < block_end_bit && self.stream_pos < target_stream_end {
                    let sym = ld.decode(&mut br)? as usize;
                    if sym < 256 {
                        self.window[self.unp_ptr & self.win_mask] = sym as u8;
                        self.unp_ptr = self.unp_ptr.wrapping_add(1);
                        self.stream_pos += 1;
                    } else if sym == 256 {
                        let f = read_filter(&mut br, self.stream_pos)?;
                        self.filters.push_back(f);
                    } else if sym == 257 {
                        if self.last_length > 0 {
                            self.copy_match(self.old_dist[0], self.last_length);
                        }
                    } else if sym < 262 {
                        let idx = sym - 258;
                        let dist = self.old_dist[idx];
                        for k in (1..=idx).rev() {
                            self.old_dist[k] = self.old_dist[k - 1];
                        }
                        self.old_dist[0] = dist;

                        let r_slot = rd.decode(&mut br)? as usize;
                        let len = slot_to_length(&mut br, r_slot)?;
                        self.last_length = len;
                        self.copy_match(dist, len);
                    } else {
                        let mut len = slot_to_length(&mut br, sym - 262)?;
                        let dist_slot = dd.decode(&mut br)? as usize;
                        let dist = if dist_slot < 4 {
                            dist_slot + 1
                        } else {
                            let num_bits = (dist_slot >> 1) - 1;
                            let mut d = ((2 | (dist_slot & 1)) << num_bits) + 1;
                            if num_bits >= 4 {
                                if num_bits > 4 {
                                    d += (br.get_bits(num_bits - 4)? as usize) << 4;
                                }
                                d += ldd.decode(&mut br)? as usize;
                            } else {
                                d += br.get_bits(num_bits)? as usize;
                            }
                            d
                        };

                        if dist > 0x100 {
                            len += 1;
                            if dist > 0x2000 {
                                len += 1;
                                if dist > 0x4_0000 {
                                    len += 1;
                                }
                            }
                        }

                        self.old_dist[3] = self.old_dist[2];
                        self.old_dist[2] = self.old_dist[1];
                        self.old_dist[1] = self.old_dist[0];
                        self.old_dist[0] = dist;
                        self.last_length = len;
                        self.copy_match(dist, len);
                    }

                    // Flush any completed bytes before a pending filter overlaps the window
                    self.flush_ready(&mut emitted_pos, file_start_stream_pos, target_stream_end, &mut out, false);
                    if self.stream_pos >= next_report_pos {
                        if let Some(cb) = on_bytes.as_deref_mut() {
                            cb(self.stream_pos.saturating_sub(file_start_stream_pos));
                        }
                        next_report_pos = self.stream_pos.saturating_add(256 * 1024);
                    }
                }

                // Consume trailing alignment bits up to exact block end
                if br.bit_pos < block_end_bit {
                    br.bit_pos = block_end_bit;
                }
                if hdr.last_block_in_file {
                    break;
                }
            } else {
                break;
            }
        }

        self.flush_ready(&mut emitted_pos, file_start_stream_pos, target_stream_end, &mut out, true);

        if out.len() as u64 != unpacked_size {
            return Err(CrabError::Corrupt(format!(
                "RAR5 decoded size mismatch: got {} bytes, expected {unpacked_size}",
                out.len()
            )));
        }

        Ok(out)
    }

    #[inline(always)]
    fn copy_match(&mut self, dist: usize, len: usize) {
        if dist == 0 {
            let mut rem = len;
            while rem > 0 {
                let dst = self.unp_ptr & self.win_mask;
                let chunk = rem.min(self.window.len() - dst);
                self.window[dst..dst + chunk].fill(0);
                self.unp_ptr = self.unp_ptr.wrapping_add(chunk);
                rem -= chunk;
            }
            self.stream_pos += len as u64;
            return;
        }
        if dist >= len && len >= 16 {
            let mut rem = len;
            while rem > 0 {
                let dst = self.unp_ptr & self.win_mask;
                let src = self.unp_ptr.wrapping_sub(dist) & self.win_mask;
                let chunk = rem
                    .min(self.window.len() - dst)
                    .min(self.window.len() - src);
                if src < dst && src + chunk <= dst || dst < src && dst + chunk <= src {
                    self.window.copy_within(src..src + chunk, dst);
                    self.unp_ptr = self.unp_ptr.wrapping_add(chunk);
                    rem -= chunk;
                } else {
                    break;
                }
            }
            for _ in 0..rem {
                let src = self.window[(self.unp_ptr.wrapping_sub(dist)) & self.win_mask];
                self.window[self.unp_ptr & self.win_mask] = src;
                self.unp_ptr = self.unp_ptr.wrapping_add(1);
            }
            self.stream_pos += len as u64;
            return;
        }
        for _ in 0..len {
            let src = self.window[(self.unp_ptr.wrapping_sub(dist)) & self.win_mask];
            self.window[self.unp_ptr & self.win_mask] = src;
            self.unp_ptr = self.unp_ptr.wrapping_add(1);
        }
        self.stream_pos += len as u64;
    }

    fn copy_window_range(&self, start_back: usize, count: usize, dst: &mut Vec<u8>) {
        let mut back = start_back;
        let mut rem = count;
        while rem > 0 {
            let start = self.unp_ptr.wrapping_sub(back) & self.win_mask;
            let chunk = rem.min(self.window.len() - start);
            dst.extend_from_slice(&self.window[start..start + chunk]);
            back -= chunk;
            rem -= chunk;
        }
    }

    fn flush_ready(
        &mut self,
        emitted_pos: &mut u64,
        file_start_stream_pos: u64,
        target_stream_end: u64,
        out: &mut Vec<u8>,
        final_flush: bool,
    ) {
        loop {
            if *emitted_pos >= target_stream_end {
                break;
            }
            let next_filter_start = self
                .filters
                .front()
                .map(|f| f.block_start)
                .unwrap_or(u64::MAX);

            if *emitted_pos < next_filter_start {
                let avail_until_filter = next_filter_start - *emitted_pos;
                let avail_until_stream = self.stream_pos.saturating_sub(*emitted_pos);
                let avail_until_file_end = target_stream_end.saturating_sub(*emitted_pos);
                let max_safe = if final_flush || next_filter_start < u64::MAX {
                    avail_until_stream.min(avail_until_filter).min(avail_until_file_end)
                } else {
                    // Keep up to half window buffered if streaming, or flush anything older than 0
                    avail_until_stream.min(avail_until_file_end)
                };
                if max_safe > 0 {
                    let count = max_safe as usize;
                    let back = (self.stream_pos - *emitted_pos) as usize;
                    self.copy_window_range(back, count, out);
                    *emitted_pos += count as u64;
                    continue;
                }
            }

            if let Some(f) = self.filters.front()
                && *emitted_pos == f.block_start
                && self.stream_pos >= f.block_start + f.block_length as u64
            {
                let f = self.filters.pop_front().unwrap();
                let back = (self.stream_pos - f.block_start) as usize;
                let mut raw = Vec::with_capacity(f.block_length);
                self.copy_window_range(back, f.block_length, &mut raw);
                let file_off = f.block_start.saturating_sub(file_start_stream_pos);
                let filtered = apply_filter(&f.kind, &raw, file_off);
                let take = filtered
                    .len()
                    .min((target_stream_end - *emitted_pos) as usize);
                out.extend_from_slice(&filtered[..take]);
                *emitted_pos += take as u64;
                continue;
            }
            break;
        }
    }
}
