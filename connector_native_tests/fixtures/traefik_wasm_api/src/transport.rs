//! WasmEdgeV2 socket imports for the Framework test guest.
//! No native engine, filesystem mounts or production transport claim.
use std::io::{self, Read, Write};

#[repr(C)]
struct Address {
    bytes: *const u8,
    length: u32,
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn sock_open(family: i32, kind: i32, fd: *mut u32) -> u16;
    fn sock_connect(fd: u32, address: *const Address, port: u32) -> u16;
    fn sock_getsockopt(fd: u32, level: i32, option: i32, value: *mut i32, length: u32) -> u16;
}

fn failure(value: wasi::Errno) -> io::Error {
    io::Error::from_raw_os_error(i32::from(value.raw()))
}
fn errno(value: u16) -> io::Result<()> {
    if value == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(i32::from(value)))
    }
}

pub struct Stream {
    fd: wasi::Fd,
    deadline: u64,
}

impl Stream {
    pub fn connect(unix_path: Option<&str>, tcp_port: u16) -> io::Result<Self> {
        let mut bytes = [0; 128];
        let family = if let Some(path) = unix_path {
            if !path.starts_with('/')
                || path.len() > 107
                || path.bytes().any(|b| b <= 32 || b == 127)
            {
                return Err(io::Error::other("probe Unix path rejected"));
            }
            bytes[..2].copy_from_slice(&3_u16.to_le_bytes());
            bytes[2..2 + path.len()].copy_from_slice(path.as_bytes());
            3
        } else {
            if tcp_port == 0 {
                return Err(io::Error::other("zero probe TCP port"));
            }
            bytes[..2].copy_from_slice(&1_u16.to_le_bytes());
            bytes[2..6].copy_from_slice(&[127, 0, 0, 1]);
            1
        };
        let mut fd = 0;
        // SAFETY: fd is a valid exclusive Wasm32 out-pointer for this synchronous import.
        errno(unsafe { sock_open(family, 2, &mut fd) })?;
        let mut stream = Self {
            fd,
            deadline: u64::MAX,
        };
        // SAFETY: scalar clock parameters; the binding owns its valid output pointer.
        let now = unsafe { wasi::clock_time_get(wasi::CLOCKID_MONOTONIC, 1) }.map_err(failure)?;
        stream.deadline = now
            .checked_add(500_000_000)
            .ok_or_else(|| io::Error::other("clock overflow"))?;
        // SAFETY: fd was created above and remains exclusively owned by stream.
        unsafe { wasi::fd_fdstat_set_flags(fd, wasi::FDFLAGS_NONBLOCK) }.map_err(failure)?;
        let address = Address {
            bytes: bytes.as_ptr(),
            length: 128,
        };
        // SAFETY: repr(C) descriptor and all128 referenced bytes remain live for the import.
        let result = unsafe { sock_connect(fd, &address, u32::from(tcp_port)) };
        if result != wasi::ERRNO_INPROGRESS.raw() {
            errno(result)?;
        }
        stream.wait(wasi::EVENTTYPE_FD_WRITE)?;
        let mut error = 0;
        // SAFETY: valid scalar fd and an exclusive four-byte output buffer, as the exact host ABI requires.
        errno(unsafe { sock_getsockopt(fd, 0, 2, &mut error, 4) })?;
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        Ok(stream)
    }

    fn wait(&self, event: wasi::Eventtype) -> io::Result<()> {
        let descriptor = wasi::SubscriptionFdReadwrite {
            file_descriptor: self.fd,
        };
        let descriptor_subscription = if event == wasi::EVENTTYPE_FD_READ {
            wasi::SubscriptionUU {
                fd_read: descriptor,
            }
        } else {
            wasi::SubscriptionUU {
                fd_write: descriptor,
            }
        };
        let subscriptions = [
            wasi::Subscription {
                userdata: 0,
                u: wasi::SubscriptionU {
                    tag: wasi::EVENTTYPE_CLOCK.raw(),
                    u: wasi::SubscriptionUU {
                        clock: wasi::SubscriptionClock {
                            id: wasi::CLOCKID_MONOTONIC,
                            timeout: self.deadline,
                            precision: 1,
                            flags: wasi::SUBCLOCKFLAGS_SUBSCRIPTION_CLOCK_ABSTIME,
                        },
                    },
                },
            },
            wasi::Subscription {
                userdata: 1,
                u: wasi::SubscriptionU {
                    tag: event.raw(),
                    u: descriptor_subscription,
                },
            },
        ];
        let blank = wasi::Event {
            userdata: 0,
            error: wasi::ERRNO_SUCCESS,
            type_: wasi::EVENTTYPE_CLOCK,
            fd_readwrite: wasi::EventFdReadwrite {
                nbytes: 0,
                flags: 0,
            },
        };
        let mut events = [blank; 2];
        // SAFETY: each tagged union matches its discriminant; two initialized inputs and
        // capacity for two outputs remain live and disjoint throughout the synchronous call.
        let count = unsafe { wasi::poll_oneoff(subscriptions.as_ptr(), events.as_mut_ptr(), 2) }
            .map_err(failure)?;
        if count == 0 || count > 2 {
            return Err(io::Error::other("invalid poll event count"));
        }
        if events[..count].iter().any(|e| e.userdata == 0) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute probe I/O deadline",
            ));
        }
        if events[..count]
            .iter()
            .all(|e| e.userdata == 1 && e.error == wasi::ERRNO_SUCCESS && e.type_ == event)
        {
            Ok(())
        } else {
            Err(io::Error::other("probe I/O readiness failed"))
        }
    }
}

impl Read for Stream {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        loop {
            self.wait(wasi::EVENTTYPE_FD_READ)?;
            let vectors = [wasi::Iovec {
                buf: data.as_mut_ptr(),
                buf_len: data.len(),
            }];
            // SAFETY: fd is owned; the one exclusive output slice outlives this call.
            match unsafe { wasi::fd_read(self.fd, &vectors) } {
                Ok(n) if n <= data.len() => return Ok(n),
                Ok(_) => return Err(io::Error::other("read exceeded provided buffer")),
                Err(e) if e == wasi::ERRNO_AGAIN || e == wasi::ERRNO_INTR => continue,
                Err(e) => return Err(failure(e)),
            }
        }
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        loop {
            self.wait(wasi::EVENTTYPE_FD_WRITE)?;
            let vectors = [wasi::Ciovec {
                buf: data.as_ptr(),
                buf_len: data.len(),
            }];
            // SAFETY: fd is owned; the immutable input slice remains live for this call.
            match unsafe { wasi::fd_write(self.fd, &vectors) } {
                Ok(n) if n <= data.len() => return Ok(n),
                Ok(_) => return Err(io::Error::other("write exceeded provided buffer")),
                Err(e) if e == wasi::ERRNO_AGAIN || e == wasi::ERRNO_INTR => continue,
                Err(e) => return Err(failure(e)),
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: this type is neither copied nor cloned, and owns this one descriptor.
        let _ = unsafe { wasi::fd_close(self.fd) };
    }
}
