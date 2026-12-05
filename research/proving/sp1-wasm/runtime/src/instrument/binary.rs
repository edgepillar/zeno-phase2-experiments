use super::{Error, Result};

pub(super) const HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";
pub(super) const I32: u8 = 0x7f;
pub(super) const I64: u8 = 0x7e;
pub(super) const VOID: u8 = 0x40;

pub(super) struct Reader<'a> {
    input: &'a [u8],
    pub(super) position: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub(super) fn remaining(&self) -> &'a [u8] {
        &self.input[self.position..]
    }

    pub(super) fn end(&self) -> Result<()> {
        if self.remaining().is_empty() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }

    pub(super) fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let bytes = self.remaining().get(..size).ok_or(Error::Encoding)?;
        self.position += size;
        Ok(bytes)
    }

    pub(super) fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn expect(&mut self, byte: u8) -> Result<()> {
        if self.byte()? == byte {
            Ok(())
        } else {
            Err(Error::Profile)
        }
    }

    pub(super) fn unsigned(&mut self) -> Result<u32> {
        let mut value = 0;
        for shift in (0..=28).step_by(7) {
            let byte = self.byte()?;
            if shift == 28 && byte > 0x0f {
                return Err(Error::Encoding);
            }
            value |= u32::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                if shift != 0 && byte == 0 {
                    return Err(Error::Encoding);
                }
                return Ok(value);
            }
        }
        Err(Error::Encoding)
    }

    pub(super) fn signed(&mut self, bits: u32) -> Result<i64> {
        let mut value = 0u64;
        let mut previous = 0;
        for shift in (0..bits).step_by(7) {
            let byte = self.byte()?;
            let payload = byte & 0x7f;
            let available = bits - shift;
            if available <= 7 {
                let bound = 1 << (available - 1);
                if byte >= 0x80 || (payload >= bound && payload < 0x80 - bound) {
                    return Err(Error::Encoding);
                }
            }
            value |= u64::from(payload) << shift;
            if byte < 0x80 {
                let redundant = (byte == 0 && previous & 0x40 == 0)
                    || (byte == 0x7f && previous & 0x40 != 0);
                if shift != 0 && redundant {
                    return Err(Error::Encoding);
                }
                if byte & 0x40 != 0 && shift + 7 < 64 {
                    value |= u64::MAX << (shift + 7);
                }
                return Ok(value as i64);
            }
            previous = byte;
        }
        Err(Error::Encoding)
    }

    pub(super) fn sized(&mut self) -> Result<&'a [u8]> {
        let size = self.unsigned()? as usize;
        self.take(size)
    }

    pub(super) fn count(&mut self, maximum: u32) -> Result<u32> {
        let count = self.unsigned()?;
        if count > maximum {
            return Err(Error::Limit);
        }
        // Every entry in the vectors read by this method occupies at least one byte.
        if count as usize > self.remaining().len() {
            return Err(Error::Encoding);
        }
        Ok(count)
    }

    pub(super) fn name(&mut self) -> Result<&'a str> {
        core::str::from_utf8(self.sized()?).map_err(|_| Error::Encoding)
    }

    pub(super) fn integer_type(&mut self) -> Result<u8> {
        match self.byte()? {
            ty @ (I32 | I64) => Ok(ty),
            _ => Err(Error::Profile),
        }
    }

    pub(super) fn integer_types(&mut self, maximum: u32) -> Result<&'a [u8]> {
        let count = self.count(maximum)?;
        let types = self.take(count as usize)?;
        if types.iter().all(|ty| matches!(*ty, I32 | I64)) {
            Ok(types)
        } else {
            Err(Error::Profile)
        }
    }

    pub(super) fn constant(&mut self, ty: u8) -> Result<i64> {
        let value = match ty {
            I32 => {
                self.expect(0x41)?;
                self.signed(32)?
            }
            I64 => {
                self.expect(0x42)?;
                self.signed(64)?
            }
            _ => return Err(Error::Profile),
        };
        self.expect(0x0b)?;
        Ok(value)
    }

    pub(super) fn limits(&mut self, maximum: u32) -> Result<(u32, Option<u32>)> {
        let flags = self.byte()?;
        let minimum = self.unsigned()?;
        let declared_maximum = match flags {
            0 => None,
            1 => Some(self.unsigned()?),
            _ => return Err(Error::Profile),
        };
        if minimum > maximum || declared_maximum.is_some_and(|value| value < minimum) {
            return Err(Error::Limit);
        }
        Ok((minimum, declared_maximum))
    }
}

pub(super) struct Sections<'a>([Option<&'a [u8]>; 12]);

impl<'a> Sections<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes.strip_prefix(HEADER).ok_or(Error::Encoding)?);
        let mut payloads = [None; 12];
        let mut previous = 0;
        while !reader.remaining().is_empty() {
            let id = reader.byte()?;
            if id <= previous || id > 11 || id == 8 {
                return Err(Error::Profile);
            }
            previous = id;
            payloads[usize::from(id)] = Some(reader.sized()?);
        }
        Ok(Self(payloads))
    }

    pub(super) fn get(&self, id: u8) -> Option<&'a [u8]> {
        self.0[usize::from(id)]
    }

    pub(super) fn read(&self, id: u8) -> Reader<'a> {
        // Optional sections are represented as empty vectors to keep readers uniform.
        Reader::new(self.get(id).unwrap_or(&[0]))
    }
}
