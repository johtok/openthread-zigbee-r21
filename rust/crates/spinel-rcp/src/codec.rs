//! Spinel packed uint, primitive encoder, and primitive decoder (zero-alloc).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    BufferTooSmall,
    UnexpectedEof,
    InvalidPackedUint,
}

/// Zero-allocation Spinel encoder writing into a caller-supplied slice.
pub struct SpinelEncoder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SpinelEncoder<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn len(&self) -> usize {
        self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    pub fn finish(self) -> &'a [u8] {
        &self.buf[..self.pos]
    }

    pub fn write_u8(&mut self, v: u8) -> Result<(), CodecError> {
        if self.pos >= self.buf.len() {
            return Err(CodecError::BufferTooSmall);
        }
        self.buf[self.pos] = v;
        self.pos += 1;
        Ok(())
    }

    pub fn write_i8(&mut self, v: i8) -> Result<(), CodecError> {
        self.write_u8(v as u8)
    }

    pub fn write_bool(&mut self, v: bool) -> Result<(), CodecError> {
        self.write_u8(if v { 1 } else { 0 })
    }

    pub fn write_u16(&mut self, v: u16) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    pub fn write_u32(&mut self, v: u32) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    pub fn write_u64(&mut self, v: u64) -> Result<(), CodecError> {
        self.write_bytes(&v.to_le_bytes())
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), CodecError> {
        if self.pos + data.len() > self.buf.len() {
            return Err(CodecError::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        Ok(())
    }

    /// Write Spinel `d` (2-byte LE length-prefixed data).
    pub fn write_data_with_len(&mut self, data: &[u8]) -> Result<(), CodecError> {
        self.write_u16(data.len() as u16)?;
        self.write_bytes(data)
    }

    /// Write NUL-terminated UTF-8 string (`U`).
    pub fn write_utf8(&mut self, s: &str) -> Result<(), CodecError> {
        self.write_bytes(s.as_bytes())?;
        self.write_u8(0)
    }

    /// Write Spinel 21-bit packed uint (`i`).
    pub fn write_packed_uint(&mut self, mut v: u32) -> Result<(), CodecError> {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            self.write_u8(b)?;
            if v == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Write a Spinel struct (`t(...)`): 2-byte LE length prefix followed by fields written by `f`.
    pub fn write_struct<F>(&mut self, f: F) -> Result<(), CodecError>
    where
        F: FnOnce(&mut Self) -> Result<(), CodecError>,
    {
        let len_pos = self.pos;
        self.write_u16(0)?;
        let start = self.pos;
        f(self)?;
        let slen = (self.pos - start) as u16;
        self.buf[len_pos..len_pos + 2].copy_from_slice(&slen.to_le_bytes());
        Ok(())
    }
}

/// Zero-allocation Spinel decoder reading from an immutable slice.
pub struct SpinelDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SpinelDecoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        if self.pos >= self.buf.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_i8(&mut self) -> Result<i8, CodecError> {
        Ok(self.read_u8()? as i8)
    }

    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        let s = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        let s = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.pos + n > self.buf.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub fn read_eui64(&mut self) -> Result<[u8; 8], CodecError> {
        let s = self.read_bytes(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn read_data_with_len(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.read_u16()? as usize;
        self.read_bytes(len)
    }

    pub fn read_packed_uint(&mut self) -> Result<u32, CodecError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..3 {
            let b = self.read_u8()?;
            result |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(CodecError::InvalidPackedUint)
    }
}
