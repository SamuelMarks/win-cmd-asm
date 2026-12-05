//! Direct unit/integration coverage tests for `win_mock.rs` (`SharedWinEnv`, `WinProcState`,
//! `GuestMem` string helpers, NT `*W` + Win9x `*A` + `WinCE` APIs, Registry, Reparse points,
//! Token/Privilege queries, `CreateProcessW`, `make_short_83_name`, and `wildcard_match`).

use emu_cov::arm32_pe::SparseGuestMem;
use emu_cov::win_mock::{
    GuestMem, SharedWinEnv, WinHandle, WinProcState, WinVfsNode, bs_str, make_short_83_name,
    unc_str,
};
use std::cell::RefCell;
use std::rc::Rc;
use wincmd_diag::ToolError;

fn call_api(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    api: &str,
    args: &[u64],
) -> Result<u64, ToolError> {
    proc.dispatch_api(mem, api, args, 0x2000, &mut |_| 0x9000_0000)
}

#[test]
fn shared_win_env_paths_reparse_short83_and_wildcards() -> Result<(), ToolError> {
    assert_eq!(bs_str(), "\\");
    assert_eq!(unc_str(), "\\\\");
    assert_eq!(make_short_83_name(".", 1), "");
    assert_eq!(make_short_83_name("..", 1), "");
    assert_eq!(make_short_83_name("   .txt", 0), "FILE~1.TXT");
    assert_eq!(
        make_short_83_name("VeryLongFileName.html", 1),
        "VERYLO~2.HTM"
    );

    let mut env = SharedWinEnv::new(false);
    let _ = env.normalize_key("\\\\?\\UNC\\Srv\\Shr\\a\\..\\b", false, "C:\\Work");
    let _ = env.normalize_key("\\\\?\\C:\\Dir\\.\\File.txt", false, "C:\\Work");
    let _ = env.normalize_key("C:rel.txt", false, "C:\\Work");
    let _ = env.normalize_key("\\\\Srv\\Shr\\f.txt", false, "C:\\Work");
    let _ = env.normalize_key("\\root.txt", false, "relative_cwd");
    let _ = env.normalize_key("sub.txt", false, "C:\\Work");
    let _ = env.normalize_key("sub.txt", false, "");
    let _ = env.normalize_key("", false, "nobs");

    env.mkdir("C:\\CaseDir");
    env.case_sensitive_dirs.insert(String::from("C:\\CASEDIR"));
    env.case_sensitive_dirs.insert(String::from("C:\\"));
    let (_, cs_k1) = env.normalize_key("C:\\CaseDir\\MixedCase.txt", false, "C:\\");
    let (_, cs_k2) = env.normalize_key("C:\\RootMixed.txt", false, "C:\\");
    assert!(cs_k1.contains("MixedCase.txt"));
    assert!(cs_k2.contains("RootMixed.txt"));
    env.case_sensitive_dirs.remove("C:\\");

    let _ = env.normalize_key("rel_ce.txt", true, "\\Temp");
    let _ = env.normalize_key("rel_ce2.txt", true, "\\");

    env.write_file("C:\\SubNew\\Target.txt", b"hello");
    assert!(env.read_file("C:\\SubNew").is_none());
    env.nodes.insert(
        String::from("C:\\LINK1"),
        WinVfsNode {
            display_path: String::from("C:\\Link1"),
            attrs: 0x0410,
            reparse_tag: 0xA000_0003,
            reparse_target: String::from("\\??\\C:\\SubNew\\Target.txt"),
            data: Rc::new(RefCell::new(Vec::new())),
        },
    );
    env.nodes.insert(
        String::from("C:\\SELFLOOP"),
        WinVfsNode {
            display_path: String::from("C:\\SelfLoop"),
            attrs: 0x0410,
            reparse_tag: 0xA000_0003,
            reparse_target: String::from("C:\\SelfLoop"),
            data: Rc::new(RefCell::new(Vec::new())),
        },
    );
    assert_eq!(env.read_file("C:\\Link1").as_deref(), Some(&b"hello"[..]));
    let _ = env.resolve_target_key("C:\\SELFLOOP", false, "C:\\");

    // GuestMem read_cstr(0) & write_wstr(0 / max_chars=0)
    let mut mem = SparseGuestMem::new(0x10_0000);
    mem.map_range(0x1000, 0x4000);
    assert_eq!(mem.read_cstr(0)?, "");
    assert_eq!(mem.write_wstr(0, "abc", 10)?, 3);
    assert_eq!(mem.write_wstr(0x1000, "abc", 0)?, 3);
    Ok(())
}

fn seed_guest_test_strings(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
) -> Result<(u64, u64, u64), ToolError> {
    let _ = mem.write_wstr(0x3000, r"C:\EXIST.TXT", 64)?;
    let _ = mem.write_wstr(0x3100, r"C:\NO_SUCH_DIR\NO.TXT", 64)?;
    let _ = mem.write_wstr(0x3200, r"C:\COPY.TXT", 64)?;
    let _ = mem.write_wstr(0x3300, r"C:\MOVED.TXT", 64)?;
    let _ = mem.write_wstr(0x3400, r"C:\SYMLINK", 64)?;
    let _ = mem.write_wstr(0x3500, r"C:\HARD.TXT", 64)?;
    let _ = mem.write_wstr(0x3600, r"C:\EMPTYDIR", 64)?;
    let _ = mem.write_wstr(0x3700, r"C:\NONEMPTY", 64)?;
    let _ = mem.write_wstr(0x3800, r"Software\WinCmd\Sub", 64)?;
    let _ = mem.write_wstr(0x3900, "TestVal", 64)?;
    let _ = mem.write_wstr(0x3B00, "FOO=BAR", 32)?;
    proc.env_w_addr = 0x3B00;
    Ok((0x3A00, 0x3900, 0x4000))
}

#[test]
fn win_nt_and_wince_dispatch_apis_comprehensive() -> Result<(), ToolError> {
    let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    shared.borrow_mut().write_file(r"C:\EXIST.TXT", b"payload");
    shared.borrow_mut().mkdir(r"C:\NONEMPTY");
    shared.borrow_mut().write_file(r"C:\NONEMPTY\F.TXT", b"x");
    shared.borrow_mut().mkdir(r"C:\EMPTYDIR");

    let mut proc = WinProcState::new(false, true, (10, 0, 22631), Rc::clone(&shared));
    proc.stdin_buf = vec![b'l', b'i', b'n', b'e', 13, 10];
    let mut mem = SparseGuestMem::new(0x10_0000);
    mem.map_range(0x1000, 0x20_000);

    // Populate UTF-16 & ANSI strings in guest memory
    let (a_mod, w_val, scratch) = seed_guest_test_strings(&mut proc, &mut mem)?;

    // Basic process/error/console/time/memory/disk APIs
    let _ = call_api(&mut proc, &mut mem, "VirtualAlloc", &[0, 4096])?;
    let _ = call_api(&mut proc, &mut mem, "VirtualFree", &[0])?;
    let _ = call_api(&mut proc, &mut mem, "SetLastError", &[42])?;
    assert_eq!(call_api(&mut proc, &mut mem, "GetLastError", &[])?, 42);
    let _ = call_api(&mut proc, &mut mem, "GetTickCount", &[])?;
    let _ = call_api(&mut proc, &mut mem, "GetCPInfo", &[65001, scratch])?;
    let _ = call_api(&mut proc, &mut mem, "GetCurrentProcess", &[])?;
    let _ = call_api(&mut proc, &mut mem, "GetCurrentProcessId", &[])?;
    let _ = call_api(&mut proc, &mut mem, "GlobalMemoryStatusEx", &[scratch])?;
    let _ = call_api(&mut proc, &mut mem, "GlobalMemoryStatus", &[scratch])?;
    mem.write_u32_le(scratch, 80)?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetProcessMemoryInfo",
        &[0, scratch, 80],
    )?;
    let _ = call_api(&mut proc, &mut mem, "GetLocalTime", &[scratch])?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "SystemTimeToFileTime",
        &[scratch, scratch + 32],
    )?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "FileTimeToLocalFileTime",
        &[scratch + 32, scratch + 48],
    )?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "FileTimeToSystemTime",
        &[scratch + 48, scratch],
    )?;
    mem.write_u64_le(scratch, 10)?;
    mem.write_u64_le(scratch + 8, 20)?;
    assert_eq!(
        call_api(
            &mut proc,
            &mut mem,
            "CompareFileTime",
            &[scratch, scratch + 8]
        )?,
        0xFFFF_FFFF
    );
    assert_eq!(
        call_api(&mut proc, &mut mem, "CompareFileTime", &[scratch, scratch])?,
        0
    );
    assert_eq!(
        call_api(
            &mut proc,
            &mut mem,
            "CompareFileTime",
            &[scratch + 8, scratch]
        )?,
        1
    );

    // Module handles (A & W: ADVAPI32, PSAPI, unknown)
    for (s, exp_nz) in [
        ("ADVAPI32.DLL", true),
        ("PSAPI.DLL", true),
        ("OTHER.DLL", false),
    ] {
        mem.write_slice(a_mod, s.as_bytes())?;
        mem.write_u8(a_mod + u64::try_from(s.len()).unwrap_or(0), 0)?;
        let r1 = call_api(&mut proc, &mut mem, "LoadLibraryA", &[a_mod])?;
        let _ = mem.write_wstr(scratch, s, 32)?;
        let r2 = call_api(&mut proc, &mut mem, "LoadLibraryW", &[scratch])?;
        assert_eq!(r1 != 0, exp_nz);
        assert_eq!(r2 != 0, exp_nz);
    }

    // Std handles, console, pipes, file handles, seek, DeviceIoControl (reparse + AppExecLink)
    let pr = exercise_console_and_pipe_apis(&mut proc, &mut mem, a_mod, w_val, scratch)?;
    let hf_new = exercise_createfile_and_seek_apis(&mut proc, &mut mem, scratch)?;
    exercise_reparse_and_path_apis(&mut proc, &mut mem, hf_new, scratch)?;
    exercise_registry_and_security_apis(&shared, &mut proc, &mut mem, scratch)?;
    exercise_process_wince_and_null_sweep(&shared, &mut proc, &mut mem, pr, scratch)
}

fn exercise_console_and_pipe_apis(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    a_mod: u64,
    w_val: u64,
    scratch: u64,
) -> Result<u64, ToolError> {
    let _ = call_api(proc, mem, "GetStdHandle", &[0xFFFF_FFF5])?;
    let _ = call_api(proc, mem, "GetStdHandle", &[0xFFFF_FFF4])?;
    let _ = call_api(proc, mem, "GetStdHandle", &[999])?;
    let _ = call_api(proc, mem, "SetStdHandle", &[0xFFFF_FFF5, 0x11])?;
    let _ = call_api(proc, mem, "SetStdHandle", &[0xFFFF_FFF4, 0x12])?;
    assert_eq!(call_api(proc, mem, "SetStdHandle", &[999, 0x11])?, 0);
    assert_eq!(
        call_api(proc, mem, "DuplicateHandle", &[0, 9999, 0, scratch])?,
        0
    );
    let _ = call_api(proc, mem, "DuplicateHandle", &[0, 0x11, 0, scratch])?;
    let _ = call_api(proc, mem, "GetConsoleMode", &[0x10, scratch])?;
    let _ = call_api(proc, mem, "SetConsoleMode", &[0x10, 7])?;
    let _ = call_api(proc, mem, "SetConsoleMode", &[9999, 7])?;
    let _ = call_api(proc, mem, "GetConsoleScreenBufferInfo", &[0x11, scratch])?;
    let _ = call_api(proc, mem, "SetConsoleTextAttribute", &[0x11, 0x0A])?;
    let _ = call_api(
        proc,
        mem,
        "FillConsoleOutputAttribute",
        &[0x11, 7, 10, 0, scratch],
    )?;
    let _ = call_api(
        proc,
        mem,
        "FillConsoleOutputCharacterW",
        &[0x11, 32, 10, 0, scratch],
    )?;
    let _ = call_api(proc, mem, "SetConsoleTitleW", &[w_val])?;
    let _ = call_api(proc, mem, "WriteConsoleW", &[0x11, w_val, 4, scratch, 0])?;
    let _ = call_api(proc, mem, "ReadConsoleW", &[0x10, scratch + 64, 4, scratch])?;

    let _ = call_api(proc, mem, "CreatePipe", &[scratch, scratch + 8, 0, 0])?;
    let pr = mem.read_u64_le(scratch)?;
    let pw = mem.read_u64_le(scratch + 8)?;
    assert_eq!(call_api(proc, mem, "GetFileType", &[0x10])?, 2);
    assert_eq!(call_api(proc, mem, "GetFileType", &[pr])?, 3);
    assert_eq!(call_api(proc, mem, "GetFileType", &[9999])?, 0);
    let _ = call_api(proc, mem, "WriteFile", &[pw, a_mod, 4, scratch + 16, 0])?;
    let _ = call_api(
        proc,
        mem,
        "ReadFile",
        &[pr, scratch + 32, 4, scratch + 16, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "ReadFile",
        &[pr, scratch + 32, 0, scratch + 16, 0],
    )?;
    Ok(pr)
}

fn exercise_createfile_and_seek_apis(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    scratch: u64,
) -> Result<u64, ToolError> {
    let (w_missing, w_copy, w_empty_d, a_mod) = (0x3100_u64, 0x3200_u64, 0x3600_u64, 0x3A00_u64);
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateFileW",
            &[w_empty_d, 0x8000_0000, 0, 0, 3, 0, 0]
        )?,
        u64::MAX
    );
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateFileW",
            &[w_missing, 0x4000_0000, 0, 0, 2, 0, 0]
        )?,
        u64::MAX
    );
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateFileW",
            &[w_missing, 0x8000_0000, 0, 0, 3, 0, 0]
        )?,
        u64::MAX
    );
    let hf_new = call_api(
        proc,
        mem,
        "CreateFileW",
        &[w_copy, 0xC000_0000, 0, 0, 4, 0, 0],
    )?;
    assert_eq!(call_api(proc, mem, "GetFileType", &[hf_new])?, 1);
    let _ = call_api(proc, mem, "SetFilePointerEx", &[hf_new, 4, scratch, 0])?;
    let _ = call_api(proc, mem, "WriteFile", &[hf_new, a_mod, 4, scratch + 16, 0])?;
    let _ = call_api(proc, mem, "SetFilePointerEx", &[hf_new, 0, scratch, 1])?;
    let _ = call_api(
        proc,
        mem,
        "SetFilePointerEx",
        &[hf_new, (-2_i64).cast_unsigned(), scratch, 2],
    )?;
    let _ = call_api(proc, mem, "SetFilePointerEx", &[9999, 0, scratch, 0])?;
    let _ = call_api(
        proc,
        mem,
        "ReadFile",
        &[hf_new, scratch + 64, 2, scratch + 16, 0],
    )?;
    let _ = call_api(proc, mem, "GetFileSizeEx", &[hf_new, scratch])?;
    let _ = call_api(proc, mem, "GetFileSizeEx", &[9999, scratch])?;
    let _ = call_api(proc, mem, "GetFileSize", &[hf_new, scratch])?;
    let _ = call_api(proc, mem, "GetFileSize", &[9999, scratch])?;
    let _ = call_api(
        proc,
        mem,
        "GetFinalPathNameByHandleW",
        &[hf_new, scratch + 128, 64, 0],
    )?;
    let _ = call_api(proc, mem, "GetFinalPathNameByHandleW", &[hf_new, 0, 0, 0])?;
    let _ = call_api(
        proc,
        mem,
        "GetFinalPathNameByHandleW",
        &[9999, scratch + 128, 64, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "NtQueryInformationFile",
        &[hf_new, scratch, scratch + 16, 4, 71],
    )?;
    let _ = call_api(
        proc,
        mem,
        "NtQueryInformationFile",
        &[9999, scratch, scratch + 16, 4, 71],
    )?;
    let _ = call_api(
        proc,
        mem,
        "NtQueryInformationFile",
        &[hf_new, scratch, scratch + 16, 4, 99],
    )?;
    let _ = call_api(proc, mem, "GetMachineTypeAttributes", &[0xAA64, scratch])?;
    Ok(hf_new)
}

fn exercise_reparse_and_path_apis(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    hf_new: u64,
    scratch: u64,
) -> Result<(), ToolError> {
    // DeviceIoControl: invalid handle, get tag==0, set junction, get junction, set AppExecLink (0x8000_001B), get AppExecLink, unknown code
    assert_eq!(
        call_api(
            proc,
            mem,
            "DeviceIoControl",
            &[9999, 0x0009_00A8, 0, 0, scratch, 256, scratch + 300, 0]
        )?,
        0
    );
    assert_eq!(
        call_api(
            proc,
            mem,
            "DeviceIoControl",
            &[hf_new, 0x0009_00A8, 0, 0, scratch, 256, scratch + 300, 0]
        )?,
        0
    );
    mem.write_u32_le(scratch, 0xA000_0003)?;
    let _ = mem.write_wstr(scratch + 16, r"C:\EXIST.TXT", 32)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A4, scratch, 64, 0, 0, scratch + 300, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[
            hf_new,
            0x0009_00A8,
            0,
            0,
            scratch + 512,
            256,
            scratch + 300,
            0,
        ],
    )?;
    mem.write_u32_le(scratch, 0x8000_001B)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A4, scratch, 64, 0, 0, scratch + 300, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[
            hf_new,
            0x0009_00A8,
            0,
            0,
            scratch + 512,
            256,
            scratch + 300,
            0,
        ],
    )?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "DeviceIoControl",
            &[hf_new, 0xDEAD, 0, 0, 0, 0, 0, 0]
        )?,
        0
    );
    let _ = call_api(proc, mem, "CloseHandle", &[hf_new])?;
    exercise_path_and_link_apis(proc, mem, scratch)
}

fn exercise_path_and_link_apis(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    scratch: u64,
) -> Result<(), ToolError> {
    let (w_exist, w_missing, w_copy, w_moved, w_sym, w_hard, w_empty_d, w_nonempty_d, w_val) = (
        0x3000, 0x3100, 0x3200, 0x3300, 0x3400, 0x3500, 0x3600, 0x3700, 0x3900,
    );
    let _ = call_api(proc, mem, "GetShortPathNameW", &[w_exist, scratch, 64])?;
    let _ = call_api(proc, mem, "GetShortPathNameW", &[w_exist, 0, 0])?;
    let _ = call_api(proc, mem, "GetTempPathW", &[64, scratch])?;
    let _ = call_api(proc, mem, "GetTempPathW", &[0, 0])?;
    let _ = call_api(
        proc,
        mem,
        "GetFullPathNameW",
        &[w_exist, 64, scratch, scratch + 256],
    )?;
    let _ = call_api(proc, mem, "GetFullPathNameW", &[w_exist, 0, 0, 0])?;
    let _ = call_api(
        proc,
        mem,
        "GetDiskFreeSpaceW",
        &[0, scratch, scratch + 4, scratch + 8, scratch + 12],
    )?;
    let _ = call_api(
        proc,
        mem,
        "GetDiskFreeSpaceExW",
        &[0, scratch, scratch + 8, scratch + 16],
    )?;
    let _ = call_api(proc, mem, "GetDriveTypeW", &[0])?;
    let _ = call_api(
        proc,
        mem,
        "GetVolumeInformationW",
        &[
            0,
            scratch,
            32,
            scratch + 80,
            scratch + 84,
            scratch + 88,
            scratch + 96,
            32,
        ],
    )?;
    let _ = call_api(proc, mem, "SetCurrentDirectoryW", &[w_empty_d])?;
    let _ = call_api(proc, mem, "SetCurrentDirectoryW", &[w_missing])?;
    let _ = call_api(proc, mem, "GetVersionExW", &[scratch])?;
    let _ = call_api(proc, mem, "RtlGetVersion", &[scratch])?;
    mem.write_u32_le(scratch, 2)?;
    let _ = call_api(proc, mem, "GetComputerNameExW", &[0, scratch + 16, scratch])?;
    let _ = call_api(proc, mem, "GetComputerNameExW", &[0, scratch + 16, scratch])?; // now cap >= len!
    mem.write_u32_le(scratch, 2)?;
    let _ = call_api(proc, mem, "GetComputerNameW", &[scratch + 16, scratch])?;
    let _ = call_api(proc, mem, "GetComputerNameW", &[scratch + 16, scratch])?;
    let _ = mem.write_wstr(scratch, "FOO", 16)?;
    let _ = call_api(
        proc,
        mem,
        "GetEnvironmentVariableW",
        &[scratch, scratch + 64, 32],
    )?;
    let _ = call_api(proc, mem, "GetEnvironmentVariableW", &[scratch, 0, 0])?;
    let _ = call_api(proc, mem, "SetEnvironmentVariableW", &[scratch, w_val])?;
    let _ = call_api(
        proc,
        mem,
        "GetEnvironmentVariableW",
        &[scratch, scratch + 64, 32],
    )?;
    let _ = call_api(proc, mem, "SetEnvironmentVariableW", &[scratch, 0])?;
    let _ = call_api(
        proc,
        mem,
        "GetEnvironmentVariableW",
        &[w_val, scratch + 64, 32],
    )?;

    // File ops: SetFileAttributesW miss, DeleteFileW miss, RemoveDirectoryW (miss, file->267, symlink, non-empty->145, empty->ok),
    // CopyFileW miss, MoveFileW ok & miss, CreateSymbolicLinkW (dir & file), CreateHardLinkW ok & miss
    let _ = call_api(proc, mem, "SetFileAttributesW", &[w_missing, 0x20])?;
    let _ = call_api(proc, mem, "DeleteFileW", &[w_missing])?;
    let _ = call_api(proc, mem, "CreateSymbolicLinkW", &[w_sym, w_exist, 1])?;
    let _ = call_api(proc, mem, "RemoveDirectoryW", &[w_missing])?;
    let _ = call_api(proc, mem, "RemoveDirectoryW", &[w_exist])?;
    let _ = call_api(proc, mem, "RemoveDirectoryW", &[w_sym])?;
    let _ = call_api(proc, mem, "RemoveDirectoryW", &[w_nonempty_d])?;
    let _ = call_api(proc, mem, "RemoveDirectoryW", &[w_empty_d])?;
    let _ = call_api(proc, mem, "CopyFileW", &[w_missing, w_copy, 0])?;
    let _ = call_api(proc, mem, "CreateHardLinkW", &[w_hard, w_exist, 0])?;
    let _ = call_api(proc, mem, "CreateHardLinkW", &[w_hard, w_missing, 0])?;
    let _ = call_api(proc, mem, "MoveFileW", &[w_hard, w_moved])?;
    let _ = call_api(proc, mem, "MoveFileW", &[w_missing, w_moved])?;

    // FindFirstFileW (root, C:*, relative) + FindNextFileW invalid handle
    for pat in ["\\\\?\\C:\\*", "\\*", "C:*", "*"] {
        let _ = mem.write_wstr(scratch, pat, 32)?;
        let fh = call_api(proc, mem, "FindFirstFileW", &[scratch, scratch + 128])?;
        let _ = call_api(proc, mem, "FindClose", &[fh])?;
    }
    assert_eq!(
        call_api(proc, mem, "FindNextFileW", &[9999, scratch + 128])?,
        0
    );
    Ok(())
}

fn exercise_registry_and_security_apis(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    scratch: u64,
) -> Result<(), ToolError> {
    let (w_key, w_val) = (0x3800_u64, 0x3900_u64);
    for root_hk in [0x8000_0000_u64, 0x8000_0001, 0x8000_0002, 0x8000_0003] {
        let _ = call_api(
            proc,
            mem,
            "RegCreateKeyExW",
            &[root_hk, w_key, 0, 0, 0, 0, 0, scratch, 0],
        )?;
    }
    let hk = mem.read_u64_le(scratch)?;
    assert_eq!(
        call_api(proc, mem, "RegSetValueExW", &[9999, w_val, 0, 1, w_val, 4])?,
        6
    );
    let _ = call_api(proc, mem, "RegSetValueExW", &[hk, w_val, 0, 1, w_val, 4])?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "RegQueryValueExW",
            &[9999, w_val, 0, scratch + 16, scratch + 32, scratch + 24]
        )?,
        6
    );
    assert_eq!(
        call_api(
            proc,
            mem,
            "RegQueryValueExW",
            &[hk, w_key, 0, scratch + 16, scratch + 32, scratch + 24]
        )?,
        2
    );
    mem.write_u32_le(scratch + 24, 16)?;
    let _ = call_api(
        proc,
        mem,
        "RegQueryValueExW",
        &[hk, w_val, 0, scratch + 16, scratch + 32, scratch + 24],
    )?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "RegEnumValueW",
            &[
                9999,
                0,
                scratch + 64,
                scratch + 16,
                0,
                scratch + 20,
                scratch + 128,
                scratch + 24
            ]
        )?,
        6
    );
    mem.write_u32_le(scratch + 16, 32)?;
    mem.write_u32_le(scratch + 24, 32)?;
    let _ = call_api(
        proc,
        mem,
        "RegEnumValueW",
        &[
            hk,
            0,
            scratch + 64,
            scratch + 16,
            0,
            scratch + 20,
            scratch + 128,
            scratch + 24,
        ],
    )?;
    let _ = call_api(
        proc,
        mem,
        "RegEnumValueW",
        &[hk, 0, 0, scratch + 16, 0, 0, 0, 0],
    )?;
    assert_eq!(
        call_api(proc, mem, "RegEnumValueW", &[hk, 9, 0, 0, 0, 0, 0, 0])?,
        259
    );
    let _ = mem.write_wstr(scratch + 200, r"Software\WinCmd", 32)?;
    exercise_registry_subkeys_and_csdir(shared, proc, mem, hk, scratch)
}

fn exercise_registry_subkeys_and_csdir(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    hk: u64,
    scratch: u64,
) -> Result<(), ToolError> {
    let (w_exist, w_key, w_val) = (0x3000_u64, 0x3800_u64, 0x3900_u64);
    let _ = call_api(
        proc,
        mem,
        "RegCreateKeyExW",
        &[0x8000_0003, scratch + 200, 0, 0, 0, 0, 0, scratch, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "RegOpenKeyExW",
        &[0x8000_0003, scratch + 200, 0, 0, scratch],
    )?;
    let hk_parent = mem.read_u64_le(scratch)?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "RegEnumKeyExW",
            &[9999, 0, scratch + 64, scratch + 16]
        )?,
        6
    );
    mem.write_u32_le(scratch + 16, 32)?;
    let _ = call_api(
        proc,
        mem,
        "RegEnumKeyExW",
        &[hk_parent, 0, scratch + 64, scratch + 16],
    )?;
    let _ = call_api(proc, mem, "RegEnumKeyExW", &[hk_parent, 0, 0, 0])?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "RegEnumKeyExW",
            &[hk_parent, 9, scratch + 64, scratch + 16]
        )?,
        259
    );
    assert_eq!(call_api(proc, mem, "RegDeleteValueW", &[9999, w_val])?, 6);
    let _ = call_api(proc, mem, "RegDeleteValueW", &[hk, w_val])?;
    let _ = mem.write_wstr(scratch + 240, "Sub", 16)?;
    let _ = call_api(proc, mem, "RegDeleteKeyW", &[hk_parent, scratch + 240])?;
    let _ = call_api(proc, mem, "RegDeleteKeyW", &[hk, scratch + 500])?;
    let _ = call_api(proc, mem, "RegDeleteKeyW", &[0x8000_0003, w_key])?;
    proc.shared.borrow_mut().registry.insert(
        String::from("HKU\\SOFTWARE\\WINCMD\\"),
        std::collections::BTreeMap::new(),
    );
    let _ = call_api(proc, mem, "RegEnumKeyExW", &[hk_parent, 0, 0, 0])?;

    let _ = call_api(proc, mem, "WriteFile", &[0x12, w_exist, 3, scratch, 0])?;
    let _ = call_api(proc, mem, "ReadFile", &[0x11, scratch + 32, 4, scratch, 0])?;
    let _ = call_api(proc, mem, "GetEnvironmentVariableW", &[w_key, scratch, 32])?;

    shared.borrow_mut().mkdir(r"C:\CSDIR");
    shared
        .borrow_mut()
        .write_file(r"C:\CSDIR\MatchMe.txt", b"1");
    shared
        .borrow_mut()
        .case_sensitive_dirs
        .insert(String::from(r"C:\CSDIR"));
    let _ = mem.write_wstr(scratch, r"C:\CSDIR\*a*", 32)?;
    let fh_cs = call_api(proc, mem, "FindFirstFileW", &[scratch, scratch + 128])?;
    let _ = call_api(proc, mem, "FindClose", &[fh_cs])?;
    Ok(())
}

fn exercise_process_wince_and_null_sweep(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    pr: u64,
    scratch: u64,
) -> Result<(), ToolError> {
    let hf_new = 9998_u64; // closed handle for negative checks
    shared.borrow_mut().write_file(r"C:\GONE.TXT", b"x");
    let _ = mem.write_wstr(scratch, r"C:\GONE.TXT", 32)?;
    let hf_gone = call_api(
        proc,
        mem,
        "CreateFileW",
        &[scratch, 0x8000_0000, 3, 0, 3, 0, 0],
    )?;
    shared.borrow_mut().nodes.remove(r"C:\GONE.TXT");
    assert_eq!(
        call_api(
            proc,
            mem,
            "DeviceIoControl",
            &[hf_gone, 0x0009_00A8, 0, 0, scratch, 64, 0, 0]
        )?,
        0
    );

    let _ = call_api(proc, mem, "OpenProcessToken", &[0, 8, scratch])?;
    let htok = mem.read_u64_le(scratch)?;
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 1, 0, 0, scratch + 16],
    )?;
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 1, scratch + 32, 64, scratch + 16],
    )?;
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 20, 0, 0, scratch + 16],
    )?;
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 20, scratch + 32, 32, scratch + 16],
    )?;
    mem.write_u32_le(scratch, 32)?;
    mem.write_u32_le(scratch + 4, 32)?;
    let _ = call_api(
        proc,
        mem,
        "LookupAccountSidW",
        &[
            0,
            scratch + 32,
            scratch + 64,
            scratch,
            scratch + 192,
            scratch + 4,
            scratch + 8,
        ],
    )?;
    mem.write_u32_le(scratch, 32)?;
    let _ = call_api(
        proc,
        mem,
        "LookupPrivilegeNameW",
        &[0, 0, scratch + 64, scratch],
    )?;
    let _ = call_api(proc, mem, "GetExitCodeProcess", &[9999, scratch])?;
    exercise_wince_and_spawn_paths(shared, proc, mem, (pr, htok, hf_gone, hf_new), scratch)
}

fn exercise_wince_and_spawn_paths(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    handles: (u64, u64, u64, u64),
    scratch: u64,
) -> Result<(), ToolError> {
    let (pr, htok, hf_gone, hf_new) = handles;
    let (w_exist, w_key, w_val) = (0x3000_u64, 0x3800_u64, 0x3900_u64);

    let mut valid_pe = vec![0_u8; 0x100];
    valid_pe[0..2].copy_from_slice(b"MZ");
    valid_pe[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    valid_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    shared.borrow_mut().write_file(r"C:\APP.EXE", &valid_pe);
    shared.borrow_mut().write_file(r"C:\TINY.EXE", b"MZ_short");
    let _ = mem.write_wstr(scratch, r"C:\LEGACY.COM", 32)?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateProcessW",
            &[scratch, 0, 0, 0, 0, 0, 0, 0, scratch + 256, scratch + 384]
        )?,
        0
    );
    let _ = mem.write_wstr(scratch, r"C:\TINY.EXE", 32)?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateProcessW",
            &[scratch, 0, 0, 0, 0, 0, 0, 0, scratch + 256, scratch + 384]
        )?,
        0
    );
    let _ = mem.write_wstr(scratch, r"C:\APP.EXE", 32)?;
    let _ = call_api(
        proc,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    )?;

    let h_nul = proc.alloc_handle(WinHandle::Nul);
    let shared_ce = Rc::new(RefCell::new(SharedWinEnv::new(true)));
    shared_ce.borrow_mut().write_file(r"\EXIST.TXT", b"ce");
    shared_ce.borrow_mut().write_file(r"\APP.EXE", &valid_pe);
    let mut proc32 = WinProcState::new(true, false, (4, 20, 1088), Rc::clone(&shared_ce));
    proc32.child_runner = Some(Box::new(|_c, _e, _i, _o, _r| {
        Ok((0, Vec::new(), Vec::new()))
    }));
    let _ = call_api(&mut proc32, mem, "GlobalMemoryStatus", &[scratch])?;
    let _ = call_api(&mut proc32, mem, "GetVersionExW", &[scratch])?;
    let _ = mem.write_wstr(scratch, r"\EXIST.TXT", 32)?;
    let ce_find_h = call_api(
        &mut proc32,
        mem,
        "FindFirstFileW",
        &[scratch, scratch + 128],
    )?;
    let _ = call_api(&mut proc32, mem, "FindClose", &[ce_find_h])?;
    let _ = mem.write_wstr(scratch, r"\APP.EXE", 32)?;
    let _ = call_api(
        &mut proc32,
        mem,
        "CreateProcessW",
        &[scratch, scratch, 0, 0, 0, 0, 0, 0, 0, scratch + 384],
    )?;
    exercise_null_sweep_and_edges(
        shared,
        proc,
        &mut proc32,
        mem,
        (pr, h_nul, htok, hf_gone, hf_new, w_exist, w_key, w_val),
        scratch,
    )
}

const NULL_SWEEP_APIS: &[&str] = &[
    "GetCPInfo",
    "DuplicateHandle",
    "GetDiskFreeSpaceW",
    "GetDiskFreeSpaceExW",
    "GetVolumeInformationW",
    "GetFileTime",
    "GetLocalTime",
    "FileTimeToSystemTime",
    "FileTimeToLocalFileTime",
    "SystemTimeToFileTime",
    "WriteConsoleW",
    "ReadConsoleW",
    "GetVersionExW",
    "GetConsoleMode",
    "GetConsoleScreenBufferInfo",
    "FillConsoleOutputCharacterW",
    "FillConsoleOutputAttribute",
    "WriteFile",
    "ReadFile",
    "SetFilePointerEx",
    "GetFileSizeEx",
    "GetFileSize",
    "CreatePipe",
    "GetExitCodeProcess",
    "GlobalMemoryStatusEx",
    "GlobalMemoryStatus",
    "GetProcessMemoryInfo",
    "GetComputerNameExW",
    "GetComputerNameW",
    "GetTokenInformation",
    "LookupAccountSidW",
    "LookupPrivilegeNameW",
    "GetCurrentDirectoryA",
    "GetFullPathNameA",
    "FindFirstFileA",
    "GetEnvironmentVariableA",
    "GetMachineTypeAttributes",
    "NtQueryInformationFile",
    "DeviceIoControl",
    "WriteConsoleA",
    "ReadConsoleA",
    "FillConsoleOutputCharacterA",
    "GetDiskFreeSpaceA",
    "GetDiskFreeSpaceExA",
    "GetVolumeInformationA",
    "GetVersionExA",
];

fn exercise_null_sweep_and_edges(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    proc32: &mut WinProcState,
    mem: &mut SparseGuestMem,
    ids: (u64, u64, u64, u64, u64, u64, u64, u64),
    scratch: u64,
) -> Result<(), ToolError> {
    let (pr, h_nul, htok, hf_gone, hf_new, w_exist, w_key, w_val) = ids;
    for &api_null in NULL_SWEEP_APIS {
        let _ = call_api(proc, mem, api_null, &[0; 8]);
    }
    // Additional partial-null & handle edge cases in win_mock.rs:
    let _ = call_api(
        proc,
        mem,
        "RegCreateKeyExW",
        &[0x8000_0001, w_key, 0, 0, 0, 0, 0, scratch, 0],
    )?;
    let hk2 = mem.read_u64_le(scratch)?;
    let _ = call_api(proc, mem, "RegSetValueExW", &[hk2, w_val, 0, 1, w_val, 4])?;
    let _ = call_api(proc, mem, "RegQueryValueExW", &[hk2, w_val, 0, 0, 0, 0])?; // type_ptr=0, cb_data_ptr=0!
    let _ = call_api(proc, mem, "RegEnumValueW", &[hk2, 0, 0, 0, 0, 0, 0, 0])?; // all out ptrs 0!
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 1, scratch + 32, 64, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "GetTokenInformation",
        &[htok, 20, scratch + 32, 64, 0],
    )?;
    let _ = call_api(proc, mem, "NtQueryInformationFile", &[hf_new, 0, 0, 0, 71])?; // class=71, info_buf=0!
    // DeviceIoControl 0x0009_00A4 & 0x0009_00A8 with bytes_ret_ptr == 0 (both junction & AppExecLink + removed node)
    mem.write_u32_le(scratch, 0xA000_0003)?;
    mem.write_u16_le(scratch + 8, 0)?;
    mem.write_u16_le(scratch + 10, 4)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_gone, 0x0009_00A4, scratch, 32, 0, 0, 0, 0],
    )?; // removed node!
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A4, scratch, 32, 0, 0, 0, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A8, 0, 0, scratch + 64, 128, 0, 0],
    )?;
    mem.write_u32_le(scratch, 0x8000_001B)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A4, scratch, 32, 0, 0, 0, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_new, 0x0009_00A8, 0, 0, scratch + 64, 256, 0, 0],
    )?;
    // WriteFile past current file end (`p > fbuf.len()`) + PipeWrite when pipe removed + .exe with out-of-range lfanew + non-exe spawn target (`C:\SCRIPT.BAT` -> true!) + 32-bit STARTUPINFO
    let _ = call_api(proc, mem, "SetFilePointer", &[hf_new, 64, 0, 0])?;
    let _ = call_api(proc, mem, "WriteFile", &[hf_new, w_exist, 2, 0, 0])?;
    let h_dead_pw = proc.alloc_handle(WinHandle::PipeWrite { pipe_id: 9999 });
    let _ = call_api(proc, mem, "WriteFile", &[h_dead_pw, w_exist, 2, 0, 0])?;
    exercise_bad_lfanew_and_nt32_spawn(shared, proc, mem, scratch)?;
    exercise_final_handle_and_child_edges(
        shared,
        proc,
        proc32,
        mem,
        (pr, h_nul, hf_new, hk2, w_exist, w_val),
        scratch,
    )
}

fn exercise_bad_lfanew_and_nt32_spawn(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    scratch: u64,
) -> Result<(), ToolError> {
    let mut bad_lfanew_exe = vec![0_u8; 0x80];
    bad_lfanew_exe[0..2].copy_from_slice(b"MZ");
    bad_lfanew_exe[0x3C..0x40].copy_from_slice(&0xFFFF_u32.to_le_bytes());
    shared
        .borrow_mut()
        .write_file(r"C:\BADLFA.EXE", &bad_lfanew_exe);
    let _ = mem.write_wstr(scratch, r"C:\BADLFA.EXE", 32)?;
    assert_eq!(
        call_api(
            proc,
            mem,
            "CreateProcessW",
            &[scratch, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        )?,
        0
    );
    let _ = mem.write_wstr(scratch, r"C:\NONEXE.BAT", 32)?;
    let _ = call_api(
        proc,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    )?;
    let mut proc_nt32 = WinProcState::new(false, false, (5, 1, 2600), Rc::clone(shared));
    mem.write_u32_le(scratch + 256 + 44, 0x0100)?;
    mem.write_u32_le(scratch + 256 + 56, 0x10)?;
    mem.write_u32_le(scratch + 256 + 60, 0x11)?;
    mem.write_u32_le(scratch + 256 + 64, 0x12)?;
    let _ = mem.write_wstr(scratch, r"C:\APP.EXE", 32)?;
    let _ = call_api(
        &mut proc_nt32,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 1, 0, 0, 0, scratch + 256, scratch + 384],
    )?;
    Ok(())
}

fn exercise_final_handle_and_child_edges(
    shared: &Rc<RefCell<SharedWinEnv>>,
    proc: &mut WinProcState,
    proc32: &mut WinProcState,
    mem: &mut SparseGuestMem,
    ids: (u64, u64, u64, u64, u64, u64),
    scratch: u64,
) -> Result<(), ToolError> {
    let (pr, h_nul, _hf_new, hk2, w_exist, w_val) = ids;
    let _ = call_api(proc, mem, "FileTimeToLocalFileTime", &[scratch, 0])?;
    let _ = call_api(proc, mem, "SystemTimeToFileTime", &[scratch, 0])?;
    let _ = call_api(proc, mem, "CloseHandle", &[0x10])?;
    let _ = call_api(proc, mem, "GetProcessMemoryInfo", &[0, scratch, 16])?;
    let _ = mem.write_wstr(scratch, r"\ROOT.TXT", 32)?;
    let hf_root = call_api(
        proc32,
        mem,
        "CreateFileW",
        &[scratch, 0x4000_0000, 3, 0, 2, 0, 0],
    )?;
    let _ = call_api(proc32, mem, "CloseHandle", &[hf_root])?;
    let hf_sz = call_api(
        proc,
        mem,
        "CreateFileW",
        &[w_exist, 0xC000_0000, 3, 0, 4, 0, 0],
    )?;
    let _ = call_api(proc, mem, "GetFileSizeEx", &[hf_sz, 0])?;
    let _ = call_api(proc, mem, "GetFileSize", &[hf_sz, 0])?;
    mem.write_u32_le(scratch, 16)?;
    let _ = call_api(
        proc,
        mem,
        "RegQueryValueExW",
        &[hk2, w_val, 0, 0, 0, scratch],
    )?;
    mem.write_u32_le(scratch, 16)?;
    let _ = call_api(
        proc,
        mem,
        "RegEnumValueW",
        &[hk2, 0, 0, 0, 0, 0, 0, scratch],
    )?;
    mem.write_u32_le(scratch, 32)?;
    mem.write_u32_le(scratch + 4, 32)?;
    let _ = call_api(
        proc,
        mem,
        "LookupAccountSidW",
        &[0, 0, 0, scratch, 0, scratch + 4, 0],
    )?;
    mem.write_u32_le(scratch, 32)?;
    let _ = call_api(proc, mem, "LookupPrivilegeNameW", &[0, 0, 0, scratch])?;
    let _ = call_api(proc, mem, "GetModuleFileNameA", &[0, 0, 0])?;
    let _ = call_api(proc, mem, "SetFilePointer", &[hf_sz, 0, 0, 0])?;
    let _ = call_api(proc, mem, "WriteFile", &[hf_sz, w_exist, 2, 0, 0])?;
    let h_gone_w = proc.alloc_handle(WinHandle::File {
        key: String::from(r"C:\NO_SUCH_NODE"),
        pos: 0,
        writable: true,
    });
    let _ = call_api(proc, mem, "WriteFile", &[h_gone_w, w_exist, 2, 0, 0])?;
    let mut fresh_env = WinProcState::new(false, true, (10, 0, 22631), Rc::clone(shared));
    let _ = mem.write_wstr(scratch, "TOTALLY_UNSET_VAR", 32)?;
    let _ = call_api(
        &mut fresh_env,
        mem,
        "GetEnvironmentVariableW",
        &[scratch, 0, 0],
    )?;
    exercise_child_stdio_and_reparse_edges(proc, mem, (pr, h_nul, hf_sz), scratch)
}

fn exercise_child_stdio_and_reparse_edges(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
    handles: (u64, u64, u64),
    scratch: u64,
) -> Result<(), ToolError> {
    let (pr, h_nul, hf_sz) = handles;
    mem.write_u32_le(scratch, 0x8000_001B)?;
    mem.write_u16_le(scratch + 8, 0)?;
    mem.write_u16_le(scratch + 10, 4)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A4, scratch, 32, 0, 0, 0, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A8, 0, 0, scratch + 64, 256, scratch + 32, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A8, 0, 0, scratch + 64, 256, 0, 0],
    )?;
    mem.write_u32_le(scratch, 0xA000_0003)?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A4, scratch, 32, 0, 0, 0, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A8, 0, 0, scratch + 64, 256, scratch + 32, 0],
    )?;
    let _ = call_api(
        proc,
        mem,
        "DeviceIoControl",
        &[hf_sz, 0x0009_00A8, 0, 0, scratch + 64, 256, 0, 0],
    )?;
    mem.write_u32_le(scratch + 256 + 60, 0)?;
    proc.child_runner = Some(Box::new(|_cmd, env_rc, sin, sout, serr| {
        let mut child = WinProcState::new(false, true, (10, 0, 22631), env_rc);
        let _ = child.bind_inherited_stdio(0, sin);
        let _ = child.bind_inherited_stdio(1, sout);
        let _ = child.bind_inherited_stdio(2, serr);
        Ok((0, Vec::new(), Vec::new()))
    }));
    let _ = mem.write_wstr(scratch, r"C:\APP.EXE", 32)?;
    let _ = call_api(
        proc,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 1, 0, 0, 0, scratch + 256, 0],
    )?;
    mem.write_u32_le(scratch + 256 + 60, 0x0100)?;
    mem.write_u64_le(scratch + 256 + 80, hf_sz)?;
    mem.write_u64_le(scratch + 256 + 88, hf_sz)?;
    mem.write_u64_le(scratch + 256 + 96, 0x10)?;
    let _ = call_api(
        proc,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 1, 0, 0, 0, scratch + 256, 0],
    )?;
    proc.child_runner = Some(Box::new(|_cmd, env_rc, sin, sout, serr| {
        let mut child = WinProcState::new(false, true, (10, 0, 22631), env_rc);
        let _ = child.bind_inherited_stdio(0, sin);
        let _ = child.bind_inherited_stdio(1, sout);
        let _ = child.bind_inherited_stdio(2, serr);
        Ok((7, b"cout".to_vec(), b"cerr".to_vec()))
    }));
    mem.write_u32_le(scratch + 256 + 60, 0x0100)?;
    mem.write_u64_le(scratch + 256 + 80, pr)?;
    mem.write_u64_le(scratch + 256 + 88, h_nul)?;
    mem.write_u64_le(scratch + 256 + 96, 0x12)?;
    let _ = mem.write_wstr(scratch, r"C:\APP.EXE", 32)?;
    let _ = call_api(
        proc,
        mem,
        "CreateProcessW",
        &[scratch, 0, 0, 0, 1, 0, 0, 0, scratch + 256, scratch + 384],
    )?;
    let hp = mem.read_u64_le(scratch + 384)?;
    let _ = call_api(proc, mem, "GetExitCodeProcess", &[hp, scratch])?;
    let _ = call_api(proc, mem, "TerminateProcess", &[0, 9])?;
    assert_eq!(proc.exited, Some(9));
    Ok(())
}

#[test]
fn win9x_ansi_apis_and_era_export_gates() -> Result<(), ToolError> {
    let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    shared.borrow_mut().write_file(r"C:\A.TXT", b"9x");
    let mut proc = WinProcState::new(false, false, (4, 0, 950), Rc::clone(&shared));
    proc.is_win9x = true;
    proc.stdin_buf = b"xy".to_vec();
    let mut mem = SparseGuestMem::new(0x10_0000);
    mem.map_range(0x1000, 0x10_000);
    // Stack arg fallback check (pass empty reg_args so arg() reads 32-bit stack slot at 0x2000!)
    mem.write_u32_le(0x2000, 77)?;
    let _ = proc.dispatch_api(&mut mem, "SetLastError", &[], 0x2000, &mut |_| 0)?;
    assert_eq!(proc.last_error, 77);

    let a1 = 0x3000_u64;
    let a2 = 0x3100_u64;
    let a_miss = 0x3200_u64;
    let a_dir = 0x3300_u64;
    let a_pat = 0x3400_u64;
    let sc = 0x4000_u64;
    mem.write_slice(a1, b"C:\\A.TXT\0")?;
    mem.write_slice(a2, b"C:\\B.TXT\0")?;
    mem.write_slice(a_miss, b"C:\\MISS.TXT\0")?;
    mem.write_slice(a_dir, b"C:\\D95\0")?;
    mem.write_slice(a_pat, b"C:\\*\0")?;

    let _ = call_api(&mut proc, &mut mem, "WriteConsoleA", &[0x11, a1, 3, sc, 0])?;
    let _ = call_api(&mut proc, &mut mem, "ReadConsoleA", &[0x10, sc + 32, 2, sc])?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "FillConsoleOutputCharacterA",
        &[0x11, 32, 5, 0, sc],
    )?;
    let _ = call_api(&mut proc, &mut mem, "SetConsoleTitleA", &[a1])?;
    let _ = call_api(&mut proc, &mut mem, "IsDBCSLeadByte", &[0x81])?;
    let _ = call_api(&mut proc, &mut mem, "GetModuleFileNameA", &[0, sc + 64, 64])?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetDiskFreeSpaceA",
        &[0, sc, sc + 4, sc + 8, sc + 12],
    )?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetDiskFreeSpaceExA",
        &[0, sc, sc + 8, sc + 16],
    )?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetVolumeInformationA",
        &[0, sc, 16, sc + 32, sc + 36, sc + 40, sc + 48, 16],
    )?;
    let _ = call_api(&mut proc, &mut mem, "SetEnvironmentVariableA", &[a1, a2])?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetEnvironmentVariableA",
        &[a1, sc + 64, 64],
    )?;
    let _ = call_api(&mut proc, &mut mem, "GetEnvironmentVariableA", &[a1, 0, 0])?;
    let _ = call_api(&mut proc, &mut mem, "SetEnvironmentVariableA", &[a1, 0])?;
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetEnvironmentVariableA",
        &[a1, sc + 64, 64],
    )?;
    let _ = call_api(&mut proc, &mut mem, "GetFileAttributesA", &[a1])?;
    let _ = call_api(&mut proc, &mut mem, "GetFileAttributesA", &[a_miss])?;
    let _ = call_api(&mut proc, &mut mem, "SetFileAttributesA", &[a1, 0x20])?;
    let _ = call_api(&mut proc, &mut mem, "SetFileAttributesA", &[a_miss, 0x20])?;
    let _ = call_api(&mut proc, &mut mem, "CopyFileA", &[a1, a2, 0])?;
    let _ = call_api(&mut proc, &mut mem, "CopyFileA", &[a_miss, a2, 0])?;
    let _ = call_api(&mut proc, &mut mem, "MoveFileA", &[a2, a_dir])?;
    let _ = call_api(&mut proc, &mut mem, "MoveFileA", &[a_miss, a_dir])?;
    let _ = call_api(&mut proc, &mut mem, "DeleteFileA", &[a_dir])?;
    let _ = call_api(&mut proc, &mut mem, "DeleteFileA", &[a_miss])?;
    let _ = call_api(&mut proc, &mut mem, "CreateDirectoryA", &[a_dir])?;
    let _ = call_api(&mut proc, &mut mem, "SetCurrentDirectoryA", &[a_dir])?;
    let _ = call_api(&mut proc, &mut mem, "SetCurrentDirectoryA", &[a_miss])?;
    let _ = call_api(&mut proc, &mut mem, "GetCommandLineA", &[]);
    let _ = call_api(&mut proc, &mut mem, "GetCurrentDirectoryA", &[0, 0]);
    let _ = call_api(&mut proc, &mut mem, "GetCurrentDirectoryA", &[64, sc + 64])?;
    let _ = call_api(&mut proc, &mut mem, "GetFullPathNameA", &[a1, 0, 0, 0]);
    let _ = call_api(
        &mut proc,
        &mut mem,
        "GetFullPathNameA",
        &[a1, 64, sc + 64, sc + 120],
    )?;
    let _ = call_api(&mut proc, &mut mem, "FindFirstFileA", &[a_miss, 0]);
    let _ = call_api(&mut proc, &mut mem, "FindFirstFileA", &[a_pat, 0]);
    let hfa = call_api(&mut proc, &mut mem, "FindFirstFileA", &[a_pat, sc + 128])?;
    let _ = call_api(&mut proc, &mut mem, "FindNextFileA", &[hfa, sc + 128])?;
    let _ = call_api(&mut proc, &mut mem, "FindNextFileA", &[9999, sc + 128])?;
    let _ = call_api(&mut proc, &mut mem, "RemoveDirectoryA", &[a_dir])?;
    assert!(call_api(&mut proc, &mut mem, "TotallyBogusWin32Api", &[]).is_err());
    verify_gpa_era_export_gates(&mut proc, &mut mem)
}

fn verify_gpa_era_export_gates(
    proc: &mut WinProcState,
    mem: &mut SparseGuestMem,
) -> Result<(), ToolError> {
    let gpa_sym = 0x3800_u64;
    for (is_9x, ver, sym) in [
        (true, (4, 0, 950), "GetDiskFreeSpaceExA"),
        (false, (3, 10, 528), "GetDiskFreeSpaceExW"),
        (false, (4, 0, 1381), "CreateHardLinkW"),
        (false, (5, 0, 2195), "CreateSymbolicLinkW"),
        (false, (10, 0, 22631), "RtlGetVersion"),
    ] {
        proc.is_win9x = is_9x;
        proc.os_version = ver;
        mem.write_slice(gpa_sym, sym.as_bytes())?;
        mem.write_u8(gpa_sym + u64::try_from(sym.len()).unwrap_or(0), 0)?;
        let _ = call_api(proc, mem, "GetProcAddress", &[0x7700_0000, gpa_sym])?;
    }
    Ok(())
}
