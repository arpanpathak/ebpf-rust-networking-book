// Chapter 2 demo - the verifier's mental model, in Rust shapes.
// Portable: compiles and runs anywhere.
// Build: rustc verifier_notes.rs && ./verifier_notes
#![allow(dead_code)] // the demo only constructs Packet; keep the model complete
#[derive(Clone, Copy, Debug, PartialEq)]
enum RegType {
    Scalar,              // a plain number, no memory behind it
    Packet(u64),         // pointer into packet memory + known readable bytes
    MapValue,            // pointer into a map value
    Stack,               // pointer into the program's own stack frame
    Context,             // the hook-provided context pointer
}

#[derive(Clone, Copy, Debug)]
struct Reg {
    ty: RegType,
    val: i64,   // known value (or the range bound the verifier tracks)
}

// The checks the verifier applies to memory access: the requested offset
// must be within the readable region of the pointer's type.
fn check_read(reg: Reg, offset: u64, size: u64) -> Result<(), String> {
    match reg.ty {
        // A scalar has no memory: using it as a pointer is a type error.
        RegType::Scalar => Err(format!(
            "R used as a pointer: scalar register cannot be dereferenced"
        )),
        // Packet pointers carry a 'readable bytes' count (r=... in logs).
        RegType::Packet(readable) => {
            let end = offset.checked_add(size).ok_or("overflow")?;
            if end <= readable {
                Ok(())
            } else {
                Err(format!(
                    "invalid access to packet, off={offset} size={size}, \
                     only {readable} bytes readable"
                ))
            }
        }
        // Map values are bounds-checked against the map's value size; the
        // verifier knows that size at load time.
        RegType::MapValue => Ok(()),
        RegType::Stack => Ok(()),
        RegType::Context => Ok(()),
    }
}

fn main() {
    // The exact scenario from the rejection log in Section 2.4: an XDP
    // program reads byte 20 of a frame when only the 14-byte Ethernet
    // header has been proved readable.
    let eth_only = Reg { ty: RegType::Packet(14), val: 0 };
    match check_read(eth_only, 20, 1) {
        Ok(()) => println!("accepted (this would be a bug)"),
        Err(e) => println!("verifier: {e}"),
    }

    // The fix is the check-first discipline of Section 2.4: prove
    // data_end >= needed, then read. Here we model a check that proves
    // 24 bytes readable before reading off=20, size=4.
    let need = 20u64;
    let readable = 24u64; // after an explicit bounds check: data_end - data >= 24
    let checked = Reg { ty: RegType::Packet(readable), val: 0 };
    match check_read(checked, need, 4) {
        Ok(()) => println!("accepted after bounds check (r={readable}, off=20, size=4)"),
        Err(e) => println!("verifier: {e}"),
    }
}
