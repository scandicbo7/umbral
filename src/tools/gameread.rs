use std::ffi::c_void;

/// Read a live process through the driver: attach, walk its modules, pull the
/// PE header of the image that matters, and time a batch of reads.
///
/// Everything goes through the device - no OpenProcess on the target, which is
/// the point: the target never sees a handle from this process.
///
/// Layouts come from NocturneCore.c:
///   ATTACH 0x22A800  in {u32 pid; u32 0}
///   DETACH 0x22A808  in {u32 pid; u32 0}
///   MODULE 0x22A840  in {u32 pid; u32 nameHash; u32 0} out {u32 status; u32 size; u64 base}
///   READ   0x226804  in {u64 addr; u32 size; u32 0} out {u32 status; u32 copied; u32 0} + data
///   BATCH  0x22A822  in {u32 count; u32 0} + items{u64 addr; u32 size; u32 0}
///                    out header(12) + items{u32 status; u32 copied} + data
///
/// nameHash = FNV-1a over the module's BaseDllName, ASCII lower-cased, no
/// extension stripping ("GameAssembly.dll"), 0 means the main image.
const ATTACH: u32 = 0x22A800;
const DETACH: u32 = 0x22A808;
const MODULE: u32 = 0x22A840;
const READ: u32 = 0x226804;
const BATCH: u32 = 0x22A822;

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
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn QueryPerformanceFrequency(f: *mut i64) -> i32;
    fn QueryPerformanceCounter(c: *mut i64) -> i32;
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

fn find_pid(name: &str) -> Option<u32> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(0x0000_0002, 0);
        if snap == -1isize {
            return None;
        }
        let mut e = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let want = name.to_ascii_lowercase();
        let mut found = None;
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                let end = e.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(260);
                let got = String::from_utf16_lossy(&e.sz_exe_file[..end]).to_ascii_lowercase();
                if got == want {
                    found = Some(e.th32_process_id);
                    break;
                }
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

fn module_hash(name: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for ch in name.encode_utf16() {
        let mut c = ch as u32;
        if (b'A' as u32..=b'Z' as u32).contains(&c) {
            c |= 0x20;
        }
        h ^= c;
        h = h.wrapping_mul(16777619);
    }
    h
}

struct Dev(isize);

impl Dev {
    fn ioctl(&self, code: u32, input: &[u8], out: &mut [u8]) -> bool {
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                self.0,
                code,
                input.as_ptr(),
                input.len() as u32,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            ) != 0
        }
    }

    fn module(&self, pid: u32, hash: u32) -> (u32, u64, u32) {
        let mut inb = [0u8; 12];
        inb[0..4].copy_from_slice(&pid.to_le_bytes());
        inb[4..8].copy_from_slice(&hash.to_le_bytes());
        let mut out = [0u8; 16];
        if !self.ioctl(MODULE, &inb, &mut out) {
            return (u32::MAX, 0, 0);
        }
        (
            u32::from_le_bytes([out[0], out[1], out[2], out[3]]),
            u64::from_le_bytes([out[8], out[9], out[10], out[11], out[12], out[13], out[14], out[15]]),
            u32::from_le_bytes([out[4], out[5], out[6], out[7]]),
        )
    }

    fn read(&self, addr: u64, size: usize) -> Option<Vec<u8>> {
        let mut inb = [0u8; 16];
        inb[0..8].copy_from_slice(&addr.to_le_bytes());
        inb[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut out = vec![0u8; size + 12];
        if !self.ioctl(READ, &inb, &mut out) {
            return None;
        }
        if u32::from_le_bytes([out[0], out[1], out[2], out[3]]) != 0 {
            return None;
        }
        Some(out[12..].to_vec())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: gameread <device> [process.exe]");
        return;
    }
    // A device path starts with \\.\ ; anything else on the command line is the
    // process name. That way the reader can be called with just a target, and it
    // finds the device itself.
    let arg1 = args.get(1).cloned();
    let (device, target) = match arg1 {
        Some(a) if a.starts_with("\\") => (
            a,
            args.get(2).cloned().unwrap_or_else(|| "ROB RUN.exe".to_string()),
        ),
        Some(a) => {
            let d = match device_from_file().or_else(discover_device) {
                Some(d) => d,
                None => { println!("[!] no NocturneCore device found"); return; }
            };
            (d, a)
        }
        None => {
            let d = match device_from_file().or_else(discover_device) {
                Some(d) => d,
                None => { println!("[!] no NocturneCore device found"); return; }
            };
            (d, "ROB RUN.exe".to_string())
        }
    };
    let device = &device;
    let target = target;

    let Some(pid) = find_pid(&target) else {
        println!("[!] {target} is not running");
        return;
    };
    println!("[i] {target} pid {pid}");
    println!("[i] GameAssembly.dll hash 0x{:08X}", module_hash("GameAssembly.dll"));

    let name: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let h = CreateFileW(name.as_ptr(), 0xC000_0000, 0, std::ptr::null_mut(), 3, 0, 0);
        if h == -1isize {
            println!("[!] cannot open {device}: {}", std::io::Error::last_os_error());
            return;
        }
        println!("[i] device open");
        let dev = Dev(h);

        let mut inb = [0u8; 8];
        inb[0..4].copy_from_slice(&pid.to_le_bytes());
        if !dev.ioctl(ATTACH, &inb, &mut []) {
            println!("[!] attach failed: {}", std::io::Error::last_os_error());
            return;
        }
        println!("[i] attached to {pid}");

        // main image
        let (st, base, size) = dev.module(0, 0);
        println!("[i] main image     status {st}  base 0x{base:016X}  size 0x{size:X}");

        // GameAssembly
        let (st, ga, gasize) = dev.module(0, module_hash("GameAssembly.dll"));
        println!("[i] GameAssembly   status {st}  base 0x{ga:016X}  size 0x{gasize:X}");

        // its PE header, from inside the target
        if ga != 0 {
            if let Some(hdr) = dev.read(ga, 0x1000) {
                let mz = u16::from_le_bytes([hdr[0], hdr[1]]);
                let e = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
                println!("[i] GameAssembly MZ 0x{mz:04X}  e_lfanew 0x{e:X}");
                if e + 0x200 < hdr.len() {
                    let sig = &hdr[e..e + 4];
                    let machine = u16::from_le_bytes([hdr[e + 4], hdr[e + 5]]);
                    let sections = u16::from_le_bytes([hdr[e + 6], hdr[e + 7]]);
                    let opt = e + 24;
                    let entry = u32::from_le_bytes([hdr[opt + 16], hdr[opt + 17], hdr[opt + 18], hdr[opt + 19]]);
                    let image = u32::from_le_bytes([hdr[opt + 56], hdr[opt + 57], hdr[opt + 58], hdr[opt + 59]]);
                    println!(
                        "[+] PE {:?} machine 0x{machine:04X} sections {sections} entry 0x{entry:X} SizeOfImage 0x{image:X}",
                        String::from_utf8_lossy(sig)
                    );
                }
            } else {
                println!("[!] read of the GameAssembly header failed");
            }
        }

        // batch: 64 reads of the main image header, timed
        {
            const N: usize = 64;
            let mut inb = vec![0u8; 8 + N * 16];
            inb[0..4].copy_from_slice(&(N as u32).to_le_bytes());
            for i in 0..N {
                let off = 8 + i * 16;
                inb[off..off + 8].copy_from_slice(&(base + (i as u64) * 8).to_le_bytes());
                inb[off + 8..off + 12].copy_from_slice(&8u32.to_le_bytes());
            }
            let mut out = vec![0u8; 12 + N * 8 + N * 8];
            let mut f = 0i64;
            let mut t0 = 0i64;
            let mut t1 = 0i64;
            QueryPerformanceFrequency(&mut f);
            QueryPerformanceCounter(&mut t0);
            let ok = dev.ioctl(BATCH, &inb, &mut out);
            QueryPerformanceCounter(&mut t1);
            if ok {
                let us = (t1 - t0) as f64 * 1_000_000.0 / f as f64;
                println!("[+] BATCH_READ {N} items in {:.3} us of target memory", us);
            } else {
                println!("[!] batch read failed");
            }
        }

        inb[0..4].copy_from_slice(&pid.to_le_bytes());
        let _ = dev.ioctl(DETACH, &inb, &mut []);
        println!("[i] detached");
        CloseHandle(h);
    }
}

/// Find the device without being told its random suffix.
///
/// The mapper publishes `\Device\NocturneCore<suffix>` and a DOS link for it. The
/// suffix changes every run, so the reader asks the object manager for the
/// directory instead of guessing: NtOpenDirectoryObject + NtQueryDirectoryObject
/// over `\Device`, then take the first name that starts with `NocturneCore`.
fn discover_device() -> Option<String> {
    #[link(name = "ntdll")]
    extern "system" {
        fn NtOpenDirectoryObject(handle: *mut isize, access: u32, name: *const ObjAttr) -> i32;
        fn NtQueryDirectoryObject(
            handle: isize,
            buffer: *mut u8,
            length: u32,
            single: u8,
            restart: u8,
            context: *mut u32,
            returned: *mut u32,
        ) -> i32;
        fn RtlInitUnicodeString(dst: *mut ObjStr, src: *const u16);
    }

    #[repr(C)]
    struct ObjStr {
        length: u16,
        maximum: u16,
        buffer: *mut u16,
    }
    #[repr(C)]
    // OBJECT_ATTRIBUTES on x64 is 48 bytes: u32 + pad, HANDLE, PUNICODE_STRING,
    // u32 + pad, PVOID, PVOID. Getting the last field wrong makes the kernel read
    // a length that does not match the buffer, which is STATUS_DATATYPE_MISMATCH.
    struct ObjAttr {
        length: u32,
        root: isize,
        name: *mut u16,
        attributes: u32,
        security: *mut c_void,
        security_quality: *mut c_void,
    }

    unsafe {
        let mut path: Vec<u16> = "\\Device".encode_utf16().chain(std::iter::once(0)).collect();
        let mut name = ObjStr { length: 0, maximum: 0, buffer: std::ptr::null_mut() };
        RtlInitUnicodeString(&mut name, path.as_ptr());
        let mut attr = ObjAttr {
            length: std::mem::size_of::<ObjAttr>() as u32,
            root: 0,
            name: name.buffer,
            attributes: 0x40,               /* OBJ_CASE_INSENSITIVE */
            security: std::ptr::null_mut(),
            security_quality: std::ptr::null_mut(),
        };
        let mut dir: isize = 0;
        let st_open = NtOpenDirectoryObject(&mut dir, 0x0001, &attr);
        if st_open != 0 {
            println!("[!] NtOpenDirectoryObject(\\Device) -> 0x{:08X}", st_open as u32);
            return None;
        }
        let _ = &mut path;

        let mut buf = vec![0u8; 64 * 1024];
        let mut ctx = 0u32;
        let mut returned = 0u32;
        let mut found: Option<String> = None;
        loop {
            let st = NtQueryDirectoryObject(
                dir,
                buf.as_mut_ptr(),
                64 * 1024,
                0,
                0,
                &mut ctx,
                &mut returned,
            );
            // STATUS_MORE_ENTRIES (0x80000005) is the normal "buffer full"
            // answer from this call, not a failure.
            let more = st as u32 == 0x8000_0005;
            if (st != 0 && !more) || returned == 0 {
                println!("[!] NtQueryDirectoryObject -> 0x{:08X} returned {}", st as u32, returned);
                break;
            }
            // entries are { UNICODE_STRING Name; UNICODE_STRING Type; } packed,
            // 32 bytes on x64, terminated by an all-zero entry
            let mut off = 0usize;
            let mut any = false;
            while off + 32 <= returned as usize {
                let len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
                let ptr = u64::from_le_bytes([
                    buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11],
                    buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15],
                ]) as usize;
                if len == 0 || ptr == 0 {
                    break;
                }
                any = true;
                let wide = std::slice::from_raw_parts(ptr as *const u16, len / 2);
                let s = String::from_utf16_lossy(wide);
                if s.starts_with("NocturneCore") {
                    found = Some(format!("\\\\.\\{s}"));
                }
                off += 32;
            }
            if found.is_some() || !any {
                break;
            }
        }
        if let Some(x) = &found {
            println!("[i] discovered {x}");
        }
        found
    }
}
/// The console writes its device name to `%TEMP%\umbral.device` when the driver
/// comes up. Reading that file is the reliable way in: the suffix is random per
/// run and the object-directory walk needs NT internals that are not worth it.
fn device_from_file() -> Option<String> {
    let tmp = std::env::var("TEMP").ok()?;
    let path = format!("{tmp}\\umbral.device");
    let text = std::fs::read_to_string(&path).ok()?;
    let text = text.trim().to_string();
    if text.starts_with("\\\\") {
        println!("[i] device from {path}: {text}");
        Some(text)
    } else {
        None
    }
}