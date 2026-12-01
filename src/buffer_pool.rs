use std::{
    ops::{Deref, DerefMut},
    sync::{LazyLock, Mutex},
};

const DEFAULT_BUFFER_CAPACITY: usize = 4096;
const MAX_RETAINED_CAPACITY: usize = 16384;
const DEFAULT_POOL_LIMIT: usize = 256;

static GLOBAL_POOL: LazyLock<WireBufferPool> = LazyLock::new(WireBufferPool::new_default);

/// Fixed-cap pool of reusable DNS wire buffers for short-lived network I/O.
pub struct WireBufferPool {
    capacity: usize,
    max_retained_capacity: usize,
    limit: usize,
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl WireBufferPool {
    pub fn new(capacity: usize, limit: usize) -> Self {
        Self {
            capacity: capacity.max(512),
            max_retained_capacity: capacity.max(MAX_RETAINED_CAPACITY),
            limit: limit.max(1),
            buffers: Mutex::new(Vec::with_capacity(limit.min(64))),
        }
    }

    pub fn new_default() -> Self {
        Self::new(DEFAULT_BUFFER_CAPACITY, DEFAULT_POOL_LIMIT)
    }

    pub fn global() -> &'static Self {
        &GLOBAL_POOL
    }

    pub fn acquire(&self) -> PooledBuffer<'_> {
        let buffer = self
            .buffers
            .lock()
            .expect("wire buffer pool lock")
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.capacity));
        PooledBuffer {
            pool: self,
            buffer: Some(buffer),
        }
    }

    fn release(&self, mut buffer: Vec<u8>) {
        if buffer.capacity() > self.max_retained_capacity {
            return;
        }
        buffer.clear();
        let mut pool = self.buffers.lock().expect("wire buffer pool lock");
        if pool.len() < self.limit {
            pool.push(buffer);
        }
    }
}

pub struct PooledBuffer<'a> {
    pool: &'a WireBufferPool,
    buffer: Option<Vec<u8>>,
}

impl Deref for PooledBuffer<'_> {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        self.buffer.as_ref().expect("buffer present")
    }
}

impl DerefMut for PooledBuffer<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buffer.as_mut().expect("buffer present")
    }
}

impl Drop for PooledBuffer<'_> {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            self.pool.release(buffer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_buffers_and_drops_oversized_ones() {
        let pool = WireBufferPool::new(4096, 2);
        {
            let mut b1 = pool.acquire();
            b1.extend_from_slice(b"hello");
        }
        {
            let b2 = pool.acquire();
            assert!(b2.is_empty());
            assert!(b2.capacity() >= 4096);
        }
        {
            let mut big = pool.acquire();
            big.resize(MAX_RETAINED_CAPACITY + 1024, 0);
        }
        assert_eq!(pool.buffers.lock().unwrap().len(), 0);
    }
}
