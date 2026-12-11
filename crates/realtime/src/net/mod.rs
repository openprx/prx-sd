//! B0 layer 3: the network (P000 B0 design 4.2 to 4.5, batch B0-L7N).
//!
//! The enforcement is in the kernel (`src/bpf/net.bpf.c`, loaded by
//! `ebpf::net_loader` with the `ebpf` feature); this module holds what does
//! not need a kernel:
//!
//! - [`abi`]: byte-exact mirrors of `src/bpf/net.h`;
//! - [`policy`]: the family table and the connect, send, egress and order-2
//!   decisions as pure functions;
//! - [`tunnel`]: the DNS tunnelling rule of the governed DNS proxy;
//! - [`prompt`]: the P1 broker and the interface B0-L7 implements (agent
//!   channel, remembered answers, tree flags, identities), with a test
//!   agent stub.

pub mod abi;
pub mod policy;
pub mod prompt;
pub mod tunnel;
