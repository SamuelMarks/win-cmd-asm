//! Static Import Address Table (`IAT`) minimum-OS baseline verification per target ISA.
//!
//! Ensures every `@extern __imp_*` declaration is exported by the oldest operating system
//! targeted by that binary tier; newer OS APIs must be resolved dynamically via `GetProcAddress`.

use asm_conv::ast::{CanonicalModule, TopItem};
use wincmd_diag::{CpuIsa, SourceSpan, ToolError};

/// Windows NT 3.1 RTM (Build 528) & Windows 95 RTM (Build 950) `KERNEL32.DLL` static baseline.
const NT31_WIN95_K32_BASELINE: &[&str] = &[
    "CloseHandle",
    "CompareFileTime",
    "CopyFileA",
    "CopyFileW",
    "CreateDirectoryA",
    "CreateDirectoryW",
    "CreateFileA",
    "CreateFileW",
    "CreatePipe",
    "CreateProcessA",
    "CreateProcessW",
    "CreateThread",
    "DeleteFileA",
    "DeleteFileW",
    "DeviceIoControl",
    "DuplicateHandle",
    "ExitProcess",
    "FileTimeToLocalFileTime",
    "FileTimeToSystemTime",
    "FillConsoleOutputAttribute",
    "FillConsoleOutputCharacterA",
    "FillConsoleOutputCharacterW",
    "FindClose",
    "FindFirstFileA",
    "FindFirstFileW",
    "FindNextFileA",
    "FindNextFileW",
    "FreeLibrary",
    "GetACP",
    "GetCPInfo",
    "GetCommandLineA",
    "GetCommandLineW",
    "GetComputerNameA",
    "GetComputerNameW",
    "GetConsoleMode",
    "GetConsoleOutputCP",
    "GetConsoleScreenBufferInfo",
    "GetCurrentDirectoryA",
    "GetCurrentDirectoryW",
    "GetCurrentProcess",
    "GetCurrentProcessId",
    "GetDiskFreeSpaceA",
    "GetDiskFreeSpaceW",
    "GetDriveTypeA",
    "GetDriveTypeW",
    "GetEnvironmentStrings",
    "GetEnvironmentStringsA",
    "GetEnvironmentVariableA",
    "GetEnvironmentVariableW",
    "GetExitCodeProcess",
    "GetFileAttributesA",
    "GetFileAttributesW",
    "GetFileSize",
    "GetFileTime",
    "GetFileType",
    "GetFullPathNameA",
    "GetFullPathNameW",
    "GetLastError",
    "GetLocalTime",
    "GetModuleFileNameA",
    "GetModuleFileNameW",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "GetProcAddress",
    "GetStdHandle",
    "GetSystemTime",
    "GetTickCount",
    "GetVersion",
    "GetVolumeInformationA",
    "GetVolumeInformationW",
    "GlobalMemoryStatus",
    "LoadLibraryA",
    "LoadLibraryW",
    "MoveFileA",
    "MoveFileW",
    "MultiByteToWideChar",
    "PeekConsoleInputA",
    "PeekConsoleInputW",
    "PeekNamedPipe",
    "ReadConsoleA",
    "ReadConsoleInputA",
    "ReadConsoleInputW",
    "ReadConsoleW",
    "ReadFile",
    "RemoveDirectoryA",
    "RemoveDirectoryW",
    "SetConsoleCP",
    "SetConsoleCtrlHandler",
    "SetConsoleCursorPosition",
    "SetConsoleMode",
    "SetConsoleOutputCP",
    "SetConsoleTextAttribute",
    "SetConsoleTitleA",
    "SetConsoleTitleW",
    "SetCurrentDirectoryA",
    "SetCurrentDirectoryW",
    "SetEndOfFile",
    "SetEnvironmentVariableA",
    "SetEnvironmentVariableW",
    "SetErrorMode",
    "SetFileAttributesA",
    "SetFileAttributesW",
    "SetFilePointer",
    "SetFileTime",
    "SetLocalTime",
    "SetStdHandle",
    "SetUnhandledExceptionFilter",
    "Sleep",
    "VirtualAlloc",
    "VirtualFree",
    "WaitForMultipleObjects",
    "WaitForSingleObject",
    "WideCharToMultiByte",
    "WriteConsoleA",
    "WriteConsoleW",
    "WriteFile",
];

/// Additional `KERNEL32.DLL` exports present in Windows XP Pro x64 / Server 2003 SP1 (`5.02`).
const NT52_X64_EXTRA_K32: &[&str] = &[
    "CopyFileExW",
    "CreateHardLinkW",
    "FreeEnvironmentStringsA",
    "FreeEnvironmentStringsW",
    "GetComputerNameExW",
    "GetDiskFreeSpaceExA",
    "GetDiskFreeSpaceExW",
    "GetEnvironmentStringsW",
    "GetFileAttributesExW",
    "GetFileSizeEx",
    "GetShortPathNameW",
    "GlobalMemoryStatusEx",
    "IsDebuggerPresent",
    "MoveFileExW",
    "SetFilePointerEx",
    "SetHandleInformation",
];

/// Windows CE 3.0+ / Pocket PC `COREDLL.DLL` static import baseline for `ARMv4`.
const WINCE_ARMV4_COREDLL_BASELINE: &[&str] = &[
    "CloseHandle",
    "CopyFileW",
    "CreateDirectoryW",
    "CreateFileW",
    "CreateProcessW",
    "DeleteFileW",
    "DeviceIoControl",
    "FindClose",
    "FindFirstFileW",
    "FindNextFileW",
    "FreeLibrary",
    "GetCommandLineW",
    "GetDiskFreeSpaceExW",
    "GetExitCodeProcess",
    "GetFileAttributesW",
    "GetFileSize",
    "GetFileTime",
    "GetLastError",
    "GetLocalTime",
    "GetModuleFileNameW",
    "GetModuleHandleW",
    "GetProcAddressA",
    "GetProcAddressW",
    "GetTickCount",
    "GetVersionExW",
    "LoadLibraryW",
    "MoveFileW",
    "ReadFile",
    "RegCloseKey",
    "RegCreateKeyExW",
    "RegDeleteKeyW",
    "RegDeleteValueW",
    "RegEnumKeyExW",
    "RegEnumValueW",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegSetValueExW",
    "RemoveDirectoryW",
    "SetEndOfFile",
    "SetFileAttributesW",
    "SetFilePointer",
    "SetFileTime",
    "SetLocalTime",
    "Sleep",
    "TerminateProcess",
    "VirtualAlloc",
    "VirtualFree",
    "WaitForMultipleObjects",
    "WaitForSingleObject",
    "WriteFile",
];

/// Additional `KERNEL32.DLL` exports present in Windows RT 8.0 (`6.02`) and Windows 10/11 `ARM64`.
const WINRT80_WIN10_EXTRA_K32: &[&str] = &[
    "CreateSymbolicLinkW",
    "GetFinalPathNameByHandleW",
    "GetTickCount64",
];

/// Verifies all `@extern __imp_*` declarations in `module` against `isa`'s minimum-OS IAT baseline.
///
/// # Errors
///
/// Returns [`ToolError::AbiLint`] if an IAT slot uses the wrong pointer width (`dword` vs `qword`)
/// or statically imports an API absent from the target's minimum supported OS release.
pub fn verify_module_static_imports(
    module: &CanonicalModule,
    isa: CpuIsa,
) -> Result<(), ToolError> {
    for item in &module.items {
        let TopItem::Extern { symbol, kind, span } = item else {
            continue;
        };
        let Some(api) = extract_imp_api_name(symbol) else {
            continue;
        };
        verify_iat_slot_width(isa, symbol, kind, span)?;
        verify_api_in_os_baseline(isa, symbol, api, span)?;
    }
    Ok(())
}

fn extract_imp_api_name(symbol: &str) -> Option<&str> {
    let raw = symbol
        .strip_prefix("__imp__")
        .or_else(|| symbol.strip_prefix("__imp_"))?;
    Some(raw.split('@').next().unwrap_or(raw))
}

fn verify_iat_slot_width(
    isa: CpuIsa,
    symbol: &str,
    kind: &str,
    span: &SourceSpan,
) -> Result<(), ToolError> {
    let expected = match isa {
        CpuIsa::Ia32 | CpuIsa::ArmV4 | CpuIsa::ArmV7 => "dword",
        CpuIsa::X86_64 | CpuIsa::Arm64 => "qword",
        CpuIsa::X86_8086 | CpuIsa::X86_286 => return Ok(()),
    };
    if !kind.eq_ignore_ascii_case(expected) {
        return Err(ToolError::AbiLint {
            span: span.clone(),
            proc_name: "<iat>".into(),
            message: format!(
                "IAT symbol `{symbol}` on `{isa}` must have width `{expected}`, got `{kind}`"
            ),
        });
    }
    Ok(())
}

fn verify_api_in_os_baseline(
    isa: CpuIsa,
    symbol: &str,
    api: &str,
    span: &SourceSpan,
) -> Result<(), ToolError> {
    let (allowed, era_desc) = match isa {
        CpuIsa::Ia32 => (
            NT31_WIN95_K32_BASELINE.contains(&api),
            "Windows NT 3.1 RTM (3.10.528) + Windows 95 RTM (4.00.950) KERNEL32.DLL",
        ),
        CpuIsa::X86_64 => (
            NT31_WIN95_K32_BASELINE.contains(&api) || NT52_X64_EXTRA_K32.contains(&api),
            "Windows XP Pro x64 / Server 2003 SP1 (5.02) KERNEL32.DLL",
        ),
        CpuIsa::ArmV4 => (
            WINCE_ARMV4_COREDLL_BASELINE.contains(&api),
            "Windows CE 3.0+ COREDLL.DLL",
        ),
        CpuIsa::ArmV7 => (
            !api.ends_with('A')
                && (NT31_WIN95_K32_BASELINE.contains(&api)
                    || NT52_X64_EXTRA_K32.contains(&api)
                    || WINRT80_WIN10_EXTRA_K32.contains(&api)),
            "Windows RT 8.0 (6.02 ARMNT) Unicode KERNEL32.DLL",
        ),
        CpuIsa::Arm64 => (
            !api.ends_with('A')
                && (NT31_WIN95_K32_BASELINE.contains(&api)
                    || NT52_X64_EXTRA_K32.contains(&api)
                    || WINRT80_WIN10_EXTRA_K32.contains(&api)),
            "Windows 10 1709+ / Windows 11 ARM64 (10.0) Unicode KERNEL32.DLL",
        ),
        CpuIsa::X86_8086 | CpuIsa::X86_286 => {
            return Err(ToolError::AbiLint {
                span: span.clone(),
                proc_name: "<iat>".into(),
                message: format!(
                    "PE `__imp_*` import `{symbol}` is invalid in 16-bit `{isa}` module"
                ),
            });
        }
    };

    if !allowed {
        return Err(ToolError::AbiLint {
            span: span.clone(),
            proc_name: "<iat>".into(),
            message: format!(
                "static import `{symbol}` (`{api}`) violates {era_desc} baseline; resolve dynamically via `GetProcAddress`"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use asm_conv::parser::parse_canonical;

    fn check_iat(src: &str, isa: CpuIsa) -> Result<(), ToolError> {
        let m = parse_canonical("iat_test.asm", src)?;
        verify_module_static_imports(&m, isa)
    }

    #[test]
    fn enforces_x86_iat_baselines() -> Result<(), ToolError> {
        check_iat(
            "@cpu 386
@format coff32
@extern __imp__GetVersion@0, dword
@extern helper_fn, proc
",
            CpuIsa::Ia32,
        )?;
        // Post-NT 3.1 / Post-Win95 RTM exports must fail static IA-32 IAT gate
        for forbidden_ia32 in [
            "@cpu 386
@format coff32
@extern __imp__GetDiskFreeSpaceExW@16, dword
",
            "@cpu 386
@format coff32
@extern __imp__GetEnvironmentStringsW@0, dword
",
            "@cpu 386
@format coff32
@extern __imp__CreateSymbolicLinkW@12, dword
",
            "@cpu 386
@format coff32
@extern __imp__GetVersion@0, qword
",
        ] {
            assert!(check_iat(forbidden_ia32, CpuIsa::Ia32).is_err());
        }

        // XP x64 allows GetDiskFreeSpaceExW, rejects Vista+ CreateSymbolicLinkW and wrong width
        check_iat(
            "@cpu x64
@format coff64
@extern __imp_GetDiskFreeSpaceExW, qword
",
            CpuIsa::X86_64,
        )?;
        assert!(
            check_iat(
                "@cpu x64
@format coff64
@extern __imp_CreateSymbolicLinkW, qword
",
                CpuIsa::X86_64,
            )
            .is_err()
        );
        assert!(
            check_iat(
                "@cpu x64
@format coff64
@extern __imp_GetVersion, dword
",
                CpuIsa::X86_64,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn enforces_arm_and_16bit_iat_baselines() -> Result<(), ToolError> {
        // WinCE ARMv4 allows TerminateProcess, rejects desktop ExitProcess / WriteConsoleW
        check_iat(
            "@cpu armv4
@format armv4_pe
@extern __imp_TerminateProcess, dword
",
            CpuIsa::ArmV4,
        )?;
        assert!(
            check_iat(
                "@cpu armv4
@format armv4_pe
@extern __imp_ExitProcess, dword
",
                CpuIsa::ArmV4,
            )
            .is_err()
        );

        // ARMv7 & ARM64 allow CreateSymbolicLinkW, reject ANSI *A imports and post-baseline symbols
        check_iat(
            "@cpu armv7
@format armv7_pe
@extern __imp_CreateSymbolicLinkW, dword
",
            CpuIsa::ArmV7,
        )?;
        assert!(
            check_iat(
                "@cpu armv7
@format armv7_pe
@extern __imp_CreateFileA, dword
",
                CpuIsa::ArmV7,
            )
            .is_err()
        );
        check_iat(
            "@cpu arm64
@format arm64_pe
@extern __imp_CreateSymbolicLinkW, qword
",
            CpuIsa::Arm64,
        )?;
        assert!(
            check_iat(
                "@cpu arm64
@format arm64_pe
@extern __imp_CreateFileA, qword
",
                CpuIsa::Arm64,
            )
            .is_err()
        );

        // 16-bit DOS/Win16 rejects PE __imp_ symbols
        assert!(
            check_iat(
                "@cpu 8086
@format com
@extern __imp_ExitProcess, dword
",
                CpuIsa::X86_8086,
            )
            .is_err()
        );
        Ok(())
    }
}
