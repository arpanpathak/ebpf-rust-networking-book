// The control plane: accept a connection, dial the backend, insert both
// sockets into the sockhash, and let the kernel take over the data path.
use aya::{maps::SockHash, programs::SockMap, Ebpf};
use std::os::fd::AsRawFd;
use std::net::TcpListener;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;

    // Attach the SK_MSG program to the sockhash. The program runs on
    // every send on a socket inserted into this map.
    let prog: &mut SockMap = ebpf.program_mut("msg_redirect")?.try_into()?;
    prog.load()?;
    prog.attach(&aya::programs::SockMapAttachType::MsgVerdict)?;

    let mut conns: SockHash<_, u32> = ebpf.map_mut("CONNS")?.try_into()?;

    // Accept front connections; dial the backend; insert both sockets
    // under one connection id. From here on, sends on either socket are
    // redirected to the other by the kernel.
    let listener = TcpListener::bind("127.0.0.1:8080")?;
    let backend = TcpListener::bind("127.0.0.1:9090")?; // the real backend lives here
    println!("sockmap control plane ready on :8080");

    for (i, (front, _)) in listener.incoming().enumerate() {
        let conn_id = i as u32;
        let (back, _) = backend.accept()?;

        // Insert both sockets under the same key. The map stores the
        // socket objects; redirects between them stay in the kernel.
        conns.insert(conn_id, front.as_raw_fd(), 0)?;
        conns.insert(conn_id ^ 1, back.as_raw_fd(), 0)?; // distinct key per direction
        println!("connection {conn_id}: kernel now moves the bytes");
    }
    Ok(())
}
