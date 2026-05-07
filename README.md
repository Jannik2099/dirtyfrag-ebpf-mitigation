# DirtyFrag eBPF mitigation

This project is a simple eBPF LSM filter + userspace logger to prevent exploitation of the [DirtyFrag](https://github.com/V4bel/dirtyfrag) vulnerability.

## How to use

`cargo build --release && sudo ./target/release/dirtyfrag-ebpf-mitigation`

All attempts to use `socket()` with `protocol=NETLINK_XFRM` or `family=AF_RXRPC` get logged and denied. This will break non-root users of the ipsec kernel interface.

By default, processes with uid 0 are not filtered. You can add uids to the whitelist by modifying `src/bpf/filter.bpf.c:is_allowed_user`.

The LSM filter gets pinned on start, this means that it will remain active even if the userspace component gets killed.  
You can unpin it with `rm -rf /sys/fs/bpf/dirtyfrag-ebpf-mitigation`

## Dependencies

- kernel >= 5.8 with CONFIG_BPF_LSM enabled.
- Rust >= 1.85.0
- clang with the bpf target enabled
- bpftool
- libelf
- libz
- libzstd

I have only used this on kernel 5.14 myself (with rhel 9 backports), but from reading the eBPF feature timeline, any kernel since 5.8 _should_ work.

## Disclaimer

I am not affiliated with the dirtyfrag authors in any way.
