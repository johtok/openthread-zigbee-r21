//! Byte queues and USB Bulk IN termination for each CDC interface.

pub const PACKET: usize = 64;

pub struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
    pub high_water: u16,
    pub drops: u32,
}

impl<const N: usize> ByteRing<N> {
    pub const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
            high_water: 0,
            drops: 0,
        }
    }

    pub fn free(&self) -> usize {
        N - self.len
    }

    pub fn push(&mut self, data: &[u8]) {
        if data.len() > self.free() {
            self.drops = self.drops.wrapping_add(1);
            return; // If overloaded, drop a whole framed message, not a prefix.
        }
        let tail = (self.head + self.len) & (N - 1);
        let n = data.len().min(N - tail);
        self.buf[tail..tail + n].copy_from_slice(&data[..n]);
        self.buf[..data.len() - n].copy_from_slice(&data[n..]);
        self.len += data.len();
        self.high_water = self.high_water.max(self.len as u16);
    }

    fn fronts(&self, max: usize) -> (&[u8], &[u8]) {
        let len = max.min(self.len);
        let n = len.min(N - self.head);
        (&self.buf[self.head..self.head + n], &self.buf[..len - n])
    }

    fn consume(&mut self, n: usize) {
        self.head = (self.head + n) & (N - 1);
        self.len -= n;
    }

    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let (a, b) = self.fronts(out.len());
        let n = a.len() + b.len();
        out[..a.len()].copy_from_slice(a);
        out[a.len()..n].copy_from_slice(b);
        self.consume(n);
        n
    }

    /// Attempt one Bulk IN packet. Report a ZLP only once the bus accepts it.
    /// A short packet terminates the transfer without needing a separate ZLP.
    pub fn flush(&mut self, zlp: &mut bool, write: impl FnOnce(&[u8]) -> Option<usize>) -> bool {
        let (a, b) = self.fronts(PACKET);
        if a.is_empty() {
            if *zlp && write(&[]).is_some() {
                *zlp = false;
                return true;
            }
            return false;
        }
        let written = if b.is_empty() {
            write(a)
        } else {
            let mut packet = [0; PACKET];
            packet[..a.len()].copy_from_slice(a);
            packet[a.len()..a.len() + b.len()].copy_from_slice(b);
            write(&packet[..a.len() + b.len()])
        };
        if let Some(n) = written {
            *zlp = n == PACKET;
            self.consume(n);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_packet_owes_one_zlp_after_busy_bank_frees() {
        let mut ring = ByteRing::<128>::new();
        let mut zlp = false;
        ring.push(&[0xAA; PACKET]);
        assert!(!ring.flush(&mut zlp, |p| {
            assert_eq!(p, &[0xAA; PACKET]);
            Some(p.len())
        }));
        assert!(!ring.flush(&mut zlp, |p| {
            assert!(p.is_empty());
            None
        }));
        assert!(ring.flush(&mut zlp, |p| {
            assert!(p.is_empty());
            Some(0)
        }));
        assert!(!ring.flush(&mut zlp, |_| panic!("duplicate ZLP")));
    }

    #[test]
    fn wrapped_full_packet_then_short_packet_terminates_without_zlp() {
        let mut ring = ByteRing::<128>::new();
        let mut zlp = false;
        ring.push(&[1; 100]);
        assert_eq!(ring.pop(&mut [0; 100]), 100);
        ring.push(&[2; 72]);
        assert!(!ring.flush(&mut zlp, |p| {
            assert_eq!(p, &[2; PACKET]);
            Some(p.len())
        }));
        assert!(zlp);
        assert!(!ring.flush(&mut zlp, |p| {
            assert_eq!(p, &[2; 8]);
            Some(p.len())
        }));
        assert!(!ring.flush(&mut zlp, |_| panic!("short packet already terminated")));
    }

    #[test]
    fn saturation_does_not_enqueue_a_partial_frame() {
        let mut ring = ByteRing::<128>::new();
        ring.push(&[1; 127]);
        ring.push(&[2; 2]);
        let mut out = [0; 128];
        assert_eq!(ring.pop(&mut out), 127);
        assert_eq!(&out[..127], &[1; 127]);
        assert_eq!((ring.high_water, ring.drops), (127, 1));
    }
}
