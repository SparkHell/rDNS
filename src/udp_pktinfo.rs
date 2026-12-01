use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketMeta {
    pub local_ip: Option<IpAddr>,
    pub ifindex: u32,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    pub fn enable_pktinfo(socket: &UdpSocket) {
        let fd = socket.as_raw_fd();
        let on: libc::c_int = 1;
        let is_v6 = socket.local_addr().is_ok_and(|addr| addr.is_ipv6());
        unsafe {
            if is_v6 {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVPKTINFO,
                    (&raw const on).cast(),
                    std::mem::size_of_val(&on) as libc::socklen_t,
                );
            }
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                (&raw const on).cast(),
                std::mem::size_of_val(&on) as libc::socklen_t,
            );
        }
    }

    pub async fn recv_with_pktinfo(
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, PacketMeta)> {
        socket
            .async_io(Interest::READABLE, || recv_once(socket.as_raw_fd(), buf))
            .await
    }

    pub async fn send_with_pktinfo(
        socket: &UdpSocket,
        buf: &[u8],
        peer: SocketAddr,
        meta: PacketMeta,
    ) -> io::Result<usize> {
        let Some(local_ip) = meta.local_ip else {
            return socket.send_to(buf, peer).await;
        };
        socket
            .async_io(Interest::WRITABLE, || {
                send_once(socket.as_raw_fd(), buf, peer, local_ip, meta.ifindex)
            })
            .await
    }

    fn recv_once(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, PacketMeta)> {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        #[repr(C)]
        struct ControlBuf {
            _align: [libc::cmsghdr; 0],
            bytes: [u8; 128],
        }
        let mut cbuf = ControlBuf {
            _align: [],
            bytes: [0u8; 128],
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut storage).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.bytes.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.bytes.len();

        let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = sockaddr_to_std(&storage, msg.msg_namelen)?;
        let meta = parse_pktinfo(&msg);
        Ok((n as usize, peer, meta))
    }

    fn send_once(
        fd: i32,
        buf: &[u8],
        peer: SocketAddr,
        local_ip: IpAddr,
        ifindex: u32,
    ) -> io::Result<usize> {
        let (mut storage, namelen) = std_to_sockaddr(peer);
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: buf.len(),
        };
        #[repr(C)]
        struct ControlBuf {
            _align: [libc::cmsghdr; 0],
            bytes: [u8; 128],
        }
        let mut cbuf = ControlBuf {
            _align: [],
            bytes: [0u8; 128],
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut storage).cast();
        msg.msg_namelen = namelen;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.bytes.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.bytes.len();

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if !cmsg.is_null() {
                match local_ip {
                    IpAddr::V4(v4) => {
                        let pktinfo = libc::in_pktinfo {
                            ipi_ifindex: ifindex as libc::c_int,
                            ipi_spec_dst: libc::in_addr {
                                s_addr: u32::from_ne_bytes(v4.octets()),
                            },
                            ipi_addr: libc::in_addr { s_addr: 0 },
                        };
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                        std::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(),
                            pktinfo,
                        );
                        msg.msg_controllen =
                            libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                    }
                    IpAddr::V6(v6) => {
                        let pktinfo = libc::in6_pktinfo {
                            ipi6_addr: libc::in6_addr {
                                s6_addr: v6.octets(),
                            },
                            ipi6_ifindex: ifindex,
                        };
                        (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                        (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                        std::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>(),
                            pktinfo,
                        );
                        msg.msg_controllen =
                            libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                    }
                }
            }
        }

        let n = unsafe { libc::sendmsg(fd, &raw const msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn parse_pktinfo(msg: &libc::msghdr) -> PacketMeta {
        let mut meta = PacketMeta::default();
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(msg);
            while !cmsg.is_null() {
                let level = (*cmsg).cmsg_level;
                let kind = (*cmsg).cmsg_type;
                if level == libc::IPPROTO_IP && kind == libc::IP_PKTINFO {
                    let info =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>());
                    meta.local_ip = Some(IpAddr::V4(Ipv4Addr::from(
                        info.ipi_spec_dst.s_addr.to_ne_bytes(),
                    )));
                    meta.ifindex = info.ipi_ifindex.max(0) as u32;
                    break;
                } else if level == libc::IPPROTO_IPV6 && kind == libc::IPV6_PKTINFO {
                    let info =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>());
                    meta.local_ip = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                    meta.ifindex = info.ipi6_ifindex;
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(msg, cmsg);
            }
        }
        meta
    }

    fn sockaddr_to_std(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
                let addr: libc::sockaddr_in = unsafe {
                    std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
                };
                let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
                let addr: libc::sockaddr_in6 = unsafe {
                    std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
                };
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    addr.sin6_flowinfo,
                    addr.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported peer socket address family",
            )),
        }
    }

    fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                let raw = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::write_unaligned((&raw mut storage).cast(), raw);
                }
                (storage, std::mem::size_of::<libc::sockaddr_in>() as _)
            }
            SocketAddr::V6(v6) => {
                let raw = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    std::ptr::write_unaligned((&raw mut storage).cast(), raw);
                }
                (storage, std::mem::size_of::<libc::sockaddr_in6>() as _)
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn enable_pktinfo(_socket: &UdpSocket) {}

    pub async fn recv_with_pktinfo(
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, PacketMeta)> {
        let (n, peer) = socket.recv_from(buf).await?;
        Ok((n, peer, PacketMeta::default()))
    }

    pub async fn send_with_pktinfo(
        socket: &UdpSocket,
        buf: &[u8],
        peer: SocketAddr,
        _meta: PacketMeta,
    ) -> io::Result<usize> {
        socket.send_to(buf, peer).await
    }
}

pub use imp::{enable_pktinfo, recv_with_pktinfo, send_with_pktinfo};

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv4_pktinfo_roundtrip_on_loopback() -> io::Result<()> {
        let server = UdpSocket::bind("0.0.0.0:0").await?;
        enable_pktinfo(&server);
        let port = server.local_addr()?.port();

        let client = UdpSocket::bind("127.0.0.1:0").await?;
        client.send_to(b"ping", ("127.0.0.1", port)).await?;

        let mut buf = [0u8; 64];
        let (n, peer, meta) = recv_with_pktinfo(&server, &mut buf).await?;
        assert_eq!(&buf[..n], b"ping");
        #[cfg(target_os = "linux")]
        assert_eq!(meta.local_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        send_with_pktinfo(&server, b"pong", peer, meta).await?;
        let (rn, _) = client.recv_from(&mut buf).await?;
        assert_eq!(&buf[..rn], b"pong");
        Ok(())
    }
}
