// The control plane: accept a connection, dial the backend, insert both
// sockets into the sockhash, and let the kernel move the bytes (Ch.8.4).
use aya::{maps::SockHash, programs::SockMap, Ebpf};
use std::error::Error;
use std::net::TcpListener;
use std::os::fd::AsRawFd;

const KERNEL_ELF: &[u8] =
    include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel");
const FRONT_ADDR: &str = "127.0.0.1:8080";
const BACK_ADDR: &str = "127.0.0.1:9090";

fn main() -> Result<(), Box<dyn Error>> {
    let mut ebpf = Ebpf::load(KERNEL_ELF)?;

    // Attach the SK_MSG program to the sockhash: it runs on every send
    // on a socket inserted into this map.
    let prog: &mut SockMap = ebpf.program_mut("msg_redirect")?.try_into()?;
    prog.load()?;
    prog.attach(&aya::programs::SockMapAttachType::MsgVerdict)?;

    let mut conns: SockHash<_, u32> = ebpf.map_mut("CONNS")?.try_into()?;
    let front = TcpListener::bind(FRONT_ADDR)?;
    let back = TcpListener::bind(BACK_ADDR)?;
    println!("sockmap control plane ready on {FRONT_ADDR}");

    for (i, (front_sock, _)) in front.incoming().enumerate() {
        let (back_sock, _) = back.accept()?;
        let conn_id = i as u32;

        // Both sockets under the same key; redirects stay in the kernel.
        conns.insert(conn_id, front_sock.as_raw_fd(), 0)?;
        conns.insert(conn_id ^ 1, back_sock.as_raw_fd(), 0)?;
        println!("connection {conn_id}: kernel now moves the bytes");
    }
    Ok(())
}
