//! Classic socket filter for inbound PPPoE frames addressed to active WAN MACs.

use crate::Result;
use std::mem::{align_of, size_of};

pub const MAX_RAW_WAN_MACS: usize = 32;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = {
    assert!(size_of::<SockFilter>() == size_of::<libc::sock_filter>());
    assert!(align_of::<SockFilter>() == align_of::<libc::sock_filter>());
};

pub fn as_libc_slice(program: &[SockFilter]) -> &[libc::sock_filter] {
    // SAFETY: Both repr(C) types have identical integer fields in the same order,
    // size and alignment. The shared slice borrows the original allocation.
    unsafe { std::slice::from_raw_parts(program.as_ptr().cast(), program.len()) }
}

const LD_B: u16 = (libc::BPF_LD | libc::BPF_B | libc::BPF_ABS) as u16;
const LD_H: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_ABS) as u16;
const LD_W: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
const PKTTYPE: u32 = (libc::SKF_AD_OFF + libc::SKF_AD_PKTTYPE) as u32;

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jeq(k: u32, jt: usize, jf: usize) -> Result<SockFilter> {
    let offset = |n| u8::try_from(n).map_err(|_| errf!("BPF jump offset {n} exceeds 255"));
    Ok(SockFilter {
        code: JEQ,
        jt: offset(jt)?,
        jf: offset(jf)?,
        k,
    })
}

/// Compiles a socket filter that drops all frames when the MAC list is empty.
///
/// # Errors
/// Returns an error if the list exceeds the WAN MAC limit or a jump exceeds 255.
pub fn build_pppoe_filter(wan_macs: &[[u8; 6]]) -> Result<Vec<SockFilter>> {
    if wan_macs.len() > MAX_RAW_WAN_MACS {
        return Err(errf!(
            "PPPoE filter supports at most {MAX_RAW_WAN_MACS} WAN MACs"
        ));
    }
    if wan_macs.is_empty() {
        return Ok(vec![stmt(RET, 0)]);
    }

    // Jump offsets count instructions after the branch. DROP precedes ACCEPT.
    let mac_checks = 4 * wan_macs.len();
    let mut program = Vec::with_capacity(5 + mac_checks + 2);
    program.extend([
        stmt(LD_B, PKTTYPE),
        jeq(u32::from(libc::PACKET_OUTGOING), 3 + mac_checks, 0)?,
        stmt(LD_H, 12),
        jeq(0x8863, 1, 0)?,
        jeq(0x8864, 0, mac_checks)?,
    ]);
    for (index, &[a, b, c, d, e, f]) in wan_macs.iter().enumerate() {
        let remaining = wan_macs.len() - index - 1;
        program.extend([
            stmt(LD_W, 0),
            jeq(u32::from_be_bytes([a, b, c, d]), 0, 2)?,
            stmt(LD_H, 4),
            jeq(u16::from_be_bytes([e, f]).into(), 4 * remaining + 1, 0)?,
        ]);
    }
    program.extend([stmt(RET, 0), stmt(RET, 0xffff)]);
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::netns_test::{self, open_raw_packet_socket, BridgedVethTopology};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    fn evaluate(program: &[SockFilter], frame: &[u8], packet_type: u8) -> u32 {
        let mut a = 0;
        let mut pc = 0;
        loop {
            let SockFilter { code, jt, jf, k } = program[pc];
            pc += 1;
            match code {
                0x30 if k == 0xffff_f004 => a = u32::from(packet_type),
                0x30 | 0x28 | 0x20 => {
                    let width = match code {
                        0x30 => 1,
                        0x28 => 2,
                        _ => 4,
                    };
                    let Some(bytes) = frame.get(k as usize..).and_then(|b| b.get(..width)) else {
                        return 0;
                    };
                    a = bytes.iter().fold(0, |v, &b| (v << 8) | u32::from(b));
                }
                0x15 => pc += usize::from(if a == k { jt } else { jf }),
                0x06 => return k,
                _ => panic!("unexpected cBPF opcode {code:#x}"),
            }
        }
    }

    fn macs() -> [[u8; 6]; 32] {
        std::array::from_fn(|i| [2, 0x12, 0x34, (i / 2) as u8, 0x56, i as u8])
    }

    fn frame(dst: [u8; 6], ethertype: u16) -> [u8; 60] {
        let mut bytes = [0; 60];
        bytes[..6].copy_from_slice(&dst);
        bytes[6..12].copy_from_slice(&[2, 0xab, 0xcd, 0xef, 1, 2]);
        bytes[12..14].copy_from_slice(&ethertype.to_be_bytes());
        bytes
    }

    #[test]
    fn cbpf_vectors_empty_single_full_and_rejections() {
        let pool = macs();
        let empty = build_pppoe_filter(&[]).unwrap();
        assert_eq!(empty, [stmt(0x06, 0)]);
        let single = build_pppoe_filter(&pool[..1]).unwrap();
        let full = build_pppoe_filter(&pool).unwrap();
        assert!(build_pppoe_filter(&[[0; 6]; 33]).is_err());

        for ethertype in [0x8863, 0x8864] {
            for (i, &mac) in pool.iter().enumerate() {
                let bytes = frame(mac, ethertype);
                for kind in [libc::PACKET_HOST, libc::PACKET_OTHERHOST] {
                    assert_eq!(evaluate(&empty, &bytes, kind), 0);
                    assert_eq!(
                        evaluate(&single, &bytes, kind),
                        if i == 0 { 0xffff } else { 0 }
                    );
                    assert_eq!(evaluate(&full, &bytes, kind), 0xffff);
                }
                assert_eq!(evaluate(&full, &bytes, libc::PACKET_OUTGOING), 0);
            }
        }

        let host = [2, 0x12, 0x34, 0, 0x56, 0xff];
        let ppp0 = [2, 0x12, 0x34, 0xff, 0x56, 0];
        for dst in [[0xff; 6], [1, 0, 0x5e, 1, 2, 3], host, ppp0] {
            assert_eq!(evaluate(&full, &frame(dst, 0x8863), libc::PACKET_HOST), 0);
        }
        for ethertype in [0x0800, 0x0806, 0x8100, 0x86dd] {
            assert_eq!(
                evaluate(&full, &frame(pool[0], ethertype), libc::PACKET_HOST),
                0
            );
        }
        let bytes = frame(pool[0], 0x8864);
        for len in 0..14 {
            assert_eq!(evaluate(&full, &bytes[..len], libc::PACKET_HOST), 0);
        }
        assert_eq!(evaluate(&full, &bytes[..14], libc::PACKET_HOST), 0xffff);
    }

    #[test]
    fn cbpf_32_macs_within_u8_jump_budget() {
        let program = build_pppoe_filter(&macs()).unwrap();
        assert_eq!(program.len(), 135);
        let drop = 133;
        let accept = 134;
        assert_eq!(program[0], stmt(0x30, 0xffff_f004));
        assert_eq!(program[2], stmt(0x28, 12));
        assert_eq!(program[drop], stmt(0x06, 0));
        assert_eq!(program[accept], stmt(0x06, 0xffff));

        let mut max_offset = 0;
        let mut check = |pc: usize, yes: usize, no: usize| {
            let branch = program[pc];
            assert_eq!(branch.code, 0x15);
            for (target, encoded) in [(yes, branch.jt), (no, branch.jf)] {
                assert!(target < program.len());
                let displacement = target - (pc + 1);
                assert_eq!(u8::try_from(displacement), Ok(encoded));
                max_offset = max_offset.max(displacement);
            }
        };
        check(1, drop, 2);
        check(3, 5, 4);
        check(4, 5, drop);
        for entry in (5..drop).step_by(4) {
            assert_eq!(program[entry], stmt(0x20, 0));
            assert_eq!(program[entry + 2], stmt(0x28, 4));
            check(entry + 1, entry + 2, entry + 4);
            check(entry + 3, accept, entry + 4);
        }
        assert_eq!(max_offset, 131);
        assert!(jeq(0, 256, 0).is_err());
        assert!(jeq(0, 0, 256).is_err());
    }

    #[test]
    #[ignore = "requires root netns"]
    fn cbpf_kernel_attach_receive_and_lock() -> Result<()> {
        netns_test::assert_root_netns();
        let topology = BridgedVethTopology::new()?;
        for name in ["wan0_veth", "wan0_peer"] {
            netns_test::set_link_mtu(name, 2000)?;
        }
        let pool = macs();
        let incoming = open_raw_packet_socket("wan0_peer")?;
        let outgoing = open_raw_packet_socket("wan0_veth")?;
        let empty = build_pppoe_filter(&[])?;
        let rx = netns_test::open_packet_socket("wan0_veth", Some(as_libc_slice(&empty)))?;
        let quiet = Duration::from_millis(100);
        let wait = Duration::from_secs(1);
        incoming.send_frame(&frame(pool[0], 0x8863))?;
        assert_eq!(rx.recv_frame_timeout(quiet)?, None);

        for active in [&pool[..1], &pool[..]] {
            let program = build_pppoe_filter(active)?;
            rx.attach_filter(as_libc_slice(&program))?;
            for &dst in active {
                for ethertype in [0x8863, 0x8864] {
                    let bytes = frame(dst, ethertype);
                    incoming.send_frame(&bytes)?;
                    assert_eq!(
                        rx.recv_frame_timeout(wait)?.as_deref(),
                        Some(bytes.as_slice())
                    );
                }
            }
            incoming.send_frame(&frame(topology.macs["wan0_veth"], 0x8863))?;
            incoming.send_frame(&frame(pool[0], 0x0800))?;
            if active.len() == 1 {
                incoming.send_frame(&frame(pool[31], 0x8864))?;
            }
            // The control socket skips only the packet-type check.
            let monitor =
                netns_test::open_packet_socket("wan0_veth", Some(as_libc_slice(&program[2..])))?;
            let bytes = frame(pool[0], 0x8864);
            outgoing.send_frame(&bytes)?;
            assert_eq!(
                monitor.recv_frame_timeout(wait)?.as_deref(),
                Some(bytes.as_slice())
            );
            assert_eq!(rx.recv_frame_timeout(quiet)?, None);
        }
        netns_test::lock_socket_filter(rx.as_raw_fd())?;
        let error = rx.attach_filter(as_libc_slice(&empty)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        let mut bytes = frame(pool[31], 0x8864).to_vec();
        bytes.resize(2014, 0xab);
        incoming.send_frame(&bytes)?;
        assert_eq!(
            rx.recv_frame_timeout(wait)?.as_deref(),
            Some(bytes.as_slice())
        );
        Ok(())
    }
}
