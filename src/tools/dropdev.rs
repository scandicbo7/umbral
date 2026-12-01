use std::ffi::c_void;

/// Drop the device the way the console does, but say what happened at each step.
///
/// The console reports one boolean for three separate things - did the IOCTL get
/// delivered, did it succeed, and is the name gone - so "could not drop the
/// device" cannot be acted on. This measures all three.
fn main() {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sa: *mut c_void,
            disposition: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn DeviceIoControl(
            h: isize,
            code: u32,
            inbuf: *const u8,
            inlen: u32,
            outbuf: *mut u8,
            outlen: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_UNLOAD: u32 = 0x8000_2010;

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: dropdev <device>");
        return;
    }
    let name: Vec<u16> = args[1].encode_utf16().chain(std::iter::once(0)).collect();

    unsafe fn open(name: &[u16]) -> isize {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        )
    }

    unsafe {
        let h = open(&name);
        if h == -1isize {
            println!("[!] cannot open before unload: {}", std::io::Error::last_os_error());
            return;
        }
        println!("[i] open before unload: ok");

        let mut returned = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_UNLOAD,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
        println!(
            "[i] IOCTL_UNLOAD -> ok={ok} returned={returned} err={}",
            std::io::Error::last_os_error()
        );
        // The handle must be closed before the device object can be freed; the
        // console closes it, but the timing of the close against the teardown
        // work item is exactly what this measures.
        CloseHandle(h);

        for wait in [100u64, 300, 600, 1200, 2400] {
            std::thread::sleep(std::time::Duration::from_millis(wait));
            let again = open(&name);
            if again == -1isize {
                println!("[+] after {wait} ms: device is gone (open failed)");
                return;
            }
            println!("[i] after {wait} ms: still openable");
            CloseHandle(again);
        }
        println!("[!] device never went away");
    }
}
