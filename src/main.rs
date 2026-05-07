use anyhow::Result;
use libbpf_rs::RingBufferBuilder;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use log::info;
use skel_links_pin_macro::pin_skel_links;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::path::Path;
use tokio::io::unix::AsyncFd;

mod filter {
    include!(concat!(env!("OUT_DIR"), "/filter.skel.rs"));
}
mod bindings {
    #![allow(non_upper_case_globals)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use bindings::*;
use filter::*;

const PIN_DIR: &str = "/sys/fs/bpf/dirtyfrag-ebpf-mitigation";

fn handle_event(data: &[u8]) -> i32 {
    if data.len() < std::mem::size_of::<Event>() {
        return 0;
    }
    // Safety: BPF ringbuf data is aligned to 8 bytes
    // Event requires 4-byte alignment.
    // The length check above guarantees sufficient size.
    let event = unsafe { &*(data.as_ptr() as *const Event) };
    info!(
        "SOCKET_CREATE {} operation denied: pid={} uid={} comm={}",
        if event.xfrm {
            "NETLINK_XFRM"
        } else {
            "AF_RXRPC"
        },
        event.pid,
        event.uid,
        std::str::from_utf8(&event.comm).unwrap_or("unknown"),
    );
    0
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let env = env_logger::Env::default().filter_or("RUST_LOG", "info");
    env_logger::init_from_env(env);

    let builder = FilterSkelBuilder::default();

    let mut open_object = MaybeUninit::uninit();
    let open_skel = builder.open(&mut open_object)?;
    let mut skel = open_skel.load()?;

    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&skel.maps.EVENTS, handle_event)?;
    let ringbuf = rb_builder.build()?;

    /*
    // Initialize allowlist before enabling the filter.
    let map_handle = MapHandle::try_from(&skel.maps.ALLOWED_FILES)?;
    let _allowlist = AllowlistWatcher::new(allowed_paths, map_handle);
    */

    // Attach the new program first so there is no coverage gap.
    skel.attach()?;

    info!("dirtyfrag eBPF mitigation attached");

    // Now that the new program is active, atomically replace any existing pin.
    let pin_dir = Path::new(PIN_DIR);
    if pin_dir.exists() {
        for entry in std::fs::read_dir(pin_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                std::fs::remove_file(entry.path())?;
                info!(
                    "Removed previously pinned eBPF program at {}",
                    entry.path().display()
                );
            }
        }
    } else {
        std::fs::create_dir(pin_dir)?;
    }

    pin_skel_links!(FilterLinks, skel.links, pin_dir);

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    // Wrap the ring buffer's epoll fd with tokio's AsyncFd for async polling.
    let epoll_fd = ringbuf.epoll_fd();
    let async_fd = AsyncFd::with_interest(
        unsafe { BorrowedFd::borrow_raw(epoll_fd) },
        tokio::io::Interest::READABLE,
    )?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = async_fd.async_io(tokio::io::Interest::READABLE, |_| {
                let consumed = ringbuf.consume_raw();
                match consumed {
                    n if n > 0 => Ok(n),
                    0 => Err(std::io::ErrorKind::WouldBlock.into()),
                    n => Err(std::io::Error::from_raw_os_error(-n)),
                }
            }) => {},
        }
    }

    info!(
        "Userspace exiting, eBPF programs remain pinned at {}",
        PIN_DIR
    );
    Ok(())
}
