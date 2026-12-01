use std::fs;
use std::io::Write;
use std::ptr;

/// Unwrap a `.glc` vault.
///
/// The container is `GLC2` (or nothing) followed by a standard DPAPI blob - the
/// magic `01 00 00 00 d0 8c 9d df 01 15 d1 11 8c 7a 00 c0 4f c2 97 eb` is the
/// Windows Data Protection API provider GUID. That means the payload is
/// encrypted to the current user account, so it can be opened here with
/// `CryptUnprotectData` without any key the loader holds.
fn main() {
    #[link(name = "crypt32")]
    extern "system" {
        fn CryptUnprotectData(
            data_in: *const DATA_BLOB,
            description: *mut *mut u16,
            entropy: *const DATA_BLOB,
            reserved: *mut std::ffi::c_void,
            prompt: *mut std::ffi::c_void,
            flags: u32,
            data_out: *mut DATA_BLOB,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(p: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    #[repr(C)]
    struct DATA_BLOB {
        cbData: u32,
        pbData: *mut u8,
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        println!("usage: unvault <vault.glc> <out.bin>");
        return;
    }
    let input = fs::read(&args[1]).expect("read vault");

    // Locate the DPAPI blob: the provider GUID is the anchor, and the blob starts
    // four bytes before it.
    const MAGIC: [u8; 20] = [
        0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00,
        0xc0, 0x4f, 0xc2, 0x97, 0xeb,
    ];
    let mut start = None;
    for i in 0..input.len().saturating_sub(MAGIC.len()) {
        if input[i..i + MAGIC.len()] == MAGIC {
            start = Some(i);
            break;
        }
    }
    let Some(start) = start else {
        println!("[!] DPAPI blob not found");
        return;
    };
    println!("[i] blob at {start:#x}, {} bytes", input.len() - start);

    let mut blob = input[start..].to_vec();
    let mut out = DATA_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_mut_ptr(),
    };
    let mut result = DATA_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut out,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut result,
        )
    };

    if ok == 0 {
        println!("[!] CryptUnprotectData failed: {}", std::io::Error::last_os_error());
        return;
    }

    let data = unsafe { std::slice::from_raw_parts(result.pbData, result.cbData as usize) }.to_vec();
    unsafe {
        LocalFree(result.pbData as *mut std::ffi::c_void);
    }

    println!("[+] decrypted {} bytes", data.len());
    let mut f = fs::File::create(&args[2]).expect("create out");
    f.write_all(&data).expect("write");

    // Say what it is.
    if data.len() > 4 {
        if &data[0..4] == b"PK\x03\x04" {
            println!("    looks like a ZIP archive");
        } else if &data[0..2] == b"MZ" {
            println!("    looks like a PE image");
        } else {
            println!("    first bytes: {:02X?}", &data[..data.len().min(16)]);
        }
    }
}
