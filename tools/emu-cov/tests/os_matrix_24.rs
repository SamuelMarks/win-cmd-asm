//! End-to-end 24-OS × 5-Architecture × Multi-Assembler compatibility verification suite.
//!
//! Exercises the real assembled shell binaries across:
//! - MS-DOS `1.25`, `2.00`, and `4.00`
//! - Windows `1.0`, `2.0`, `2.1x`, `3.0`, `3.1 / 3.11`, `3.2`
//! - Windows `95`, `98`, `Me`
//! - Windows `NT 3.1`, `NT 3.5`, `NT 3.51`, `NT 4.0`, `2000`, `XP`, `Vista`, `7`, `8`, `8.1`, `10`, `11`

use emu_cov::arm32_pe::Arm32Vm;
use emu_cov::arm64_pe::Arm64Vm;
use emu_cov::win_mock::{BS, SharedWinEnv};
use emu_cov::x86_pe::X86PeVm;
use emu_cov::{DosEra, DosVm, Win16Era};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use wincmd_diag::ToolError;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn x86_toolchains() -> Vec<&'static str> {
    let root = repo_root();
    let tcs: Vec<&'static str> = ["nasm", "fasm", "jwasm"]
        .into_iter()
        .filter(|tc| root.join(format!("build/{tc}/dos16/WINCMD.COM")).is_file())
        .collect();
    assert!(!tcs.is_empty(), "at least one x86 toolchain must be built");
    tcs
}

fn collect_gdi_text(vm: &DosVm) -> String {
    let Some(pm) = &vm.pmode else {
        return String::new();
    };
    let mut all = String::new();
    for (_, _, bytes) in &pm.text_out_calls {
        all.push_str(&String::from_utf8_lossy(bytes));
        all.push(char::from(0x0A));
    }
    all
}

fn push_typed_line(vm: &mut DosVm, line: &str) {
    for &b in line.as_bytes() {
        vm.push_win16_msg(0x0102, u16::from(b), 0);
    }
    vm.push_win16_msg(0x0102, 0x000D, 0);
}

#[test]
fn verifies_msdos_125_200_400_across_nasm_fasm_jwasm() -> Result<(), ToolError> {
    let root = repo_root();
    for tc in x86_toolchains() {
        let wincmd = std::fs::read(root.join(format!("build/{tc}/dos16/WINCMD.COM")))?;
        let wincmd1 = std::fs::read(root.join(format!("build/{tc}/dos16/WINCMD1.COM")))?;
        let msg = std::fs::read(root.join(format!("build/{tc}/dos16/WINCMD.MSG")))?;

        // MS-DOS 1.25 (WINCMD1.COM & WINCMD.COM FCB mode)
        let mut vm125_1 = DosVm::new(DosEra::Dos125);
        vm125_1.load_com(&wincmd1, "/C VER", &[])?;
        let r125_1 = vm125_1.run(1_000_000)?;
        assert_eq!(r125_1.exit_code, 0, "{tc} DOS 1.25 WINCMD1.COM");
        assert!(
            String::from_utf8_lossy(&vm125_1.stdout).contains("1.25"),
            "{tc} DOS 1.25 WINCMD1 VER"
        );

        for (era, ver_substr) in [
            (DosEra::Dos125, "1.25"),
            (DosEra::Dos200, "2.00"),
            (DosEra::Dos400, "4.00"),
        ] {
            let mut vm = DosVm::new(era);
            vm.vfs.insert(format!("A:{BS}WINCMD.COM"), wincmd.clone());
            vm.vfs.insert(String::from("WINCMD.MSG"), msg.clone());
            vm.vfs.insert(
                String::from("HELLO.TXT"),
                vec![b'D', b'O', b'S', b'_', b'O', b'K', 13, 10],
            );
            let cmd = if era == DosEra::Dos400 {
                "/MSG /C VER"
            } else {
                "/C VER"
            };
            vm.load_com(&wincmd, cmd, &[("COMSPEC", &format!("A:{BS}WINCMD.COM"))])?;
            let res = vm.run(2_000_000)?;
            assert_eq!(res.exit_code, 0, "{tc} {era:?} exit");
            let out = String::from_utf8_lossy(&vm.stdout);
            assert!(
                out.contains(ver_substr),
                "{tc} {era:?} VER expected `{ver_substr}`, got `{out}`"
            );
        }
    }
    Ok(())
}

#[test]
fn verifies_win16_10_20_21x_30_31_311_32_across_nasm_fasm_jwasm() -> Result<(), ToolError> {
    let root = repo_root();
    for tc in x86_toolchains() {
        let exe16 = std::fs::read(root.join(format!("build/{tc}/win16/WINCMD16.EXE")))?;
        let exe286 = std::fs::read(root.join(format!("build/{tc}/win16/WINCMD286.EXE")))?;

        for (era, expected_ver) in [
            (Win16Era::Win104, "1.04"),
            (Win16Era::Win203, "2.03"),
            (Win16Era::Win210_286, "2.10"),
            (Win16Era::Win300, "3.00"),
            (Win16Era::Win310, "3.10"),
            (Win16Era::Wfw311, "3.11"),
            (Win16Era::Win320Cjk, "3.20"),
        ] {
            let mut vm = DosVm::new(DosEra::Dos400);
            vm.load_ne(&exe16, era, "/K VER")?;
            vm.push_win16_msg(0x000F, 0, 0);
            push_typed_line(&mut vm, "EXIT 0");
            let res = vm.run(2_000_000)?;
            assert_eq!(res.exit_code, 0, "{tc} WINCMD16 {era:?} exit");
            let gdi = collect_gdi_text(&vm);
            assert!(
                gdi.contains(expected_ver),
                "{tc} WINCMD16 {era:?} expected `{expected_ver}` in `{gdi}`"
            );
        }

        // Verify 80286 Protected-Mode WINCMD286.EXE on Windows 3.00, 3.10, WfW 3.11, and 3.20
        for era in [
            Win16Era::Win300,
            Win16Era::Win310,
            Win16Era::Wfw311,
            Win16Era::Win320Cjk,
        ] {
            let mut vm = DosVm::new(DosEra::Dos400);
            vm.load_ne(&exe286, era, "/K VER")?;
            vm.push_win16_msg(0x000F, 0, 0);
            push_typed_line(&mut vm, "EXIT 0");
            let res = vm.run(2_000_000)?;
            assert_eq!(res.exit_code, 0, "{tc} WINCMD286 {era:?} exit");
        }
    }
    Ok(())
}

struct Ia32EraSpec {
    label: &'static str,
    is_9x: bool,
    ver: (u32, u32, u32),
    expected: &'static str,
}

const IA32_ERAS: &[Ia32EraSpec] = &[
    Ia32EraSpec {
        label: "Win95",
        is_9x: true,
        ver: (4, 0, 950),
        expected: "1,073,741,824",
    },
    Ia32EraSpec {
        label: "Win98",
        is_9x: true,
        ver: (4, 10, 2222),
        expected: "4,294,967,296",
    },
    Ia32EraSpec {
        label: "WinMe",
        is_9x: true,
        ver: (4, 90, 3000),
        expected: "Windows 95/98/Me",
    },
    Ia32EraSpec {
        label: "NT3.1",
        is_9x: false,
        ver: (3, 10, 528),
        expected: "3.10",
    },
    Ia32EraSpec {
        label: "NT3.5",
        is_9x: false,
        ver: (3, 50, 807),
        expected: "3.50",
    },
    Ia32EraSpec {
        label: "NT3.51",
        is_9x: false,
        ver: (3, 51, 1057),
        expected: "3.51",
    },
    Ia32EraSpec {
        label: "NT4.0",
        is_9x: false,
        ver: (4, 0, 1381),
        expected: "4.0",
    },
    Ia32EraSpec {
        label: "Win2000",
        is_9x: false,
        ver: (5, 0, 2195),
        expected: "5.0",
    },
    Ia32EraSpec {
        label: "WinXP_x86",
        is_9x: false,
        ver: (5, 1, 2600),
        expected: "5.1",
    },
    Ia32EraSpec {
        label: "Vista_x86",
        is_9x: false,
        ver: (6, 0, 6002),
        expected: "6.0",
    },
    Ia32EraSpec {
        label: "Win7_x86",
        is_9x: false,
        ver: (6, 1, 7601),
        expected: "6.1",
    },
    Ia32EraSpec {
        label: "Win8_x86",
        is_9x: false,
        ver: (6, 2, 9200),
        expected: "6.2",
    },
    Ia32EraSpec {
        label: "Win8.1_x86",
        is_9x: false,
        ver: (6, 3, 9600),
        expected: "6.3",
    },
    Ia32EraSpec {
        label: "Win10_x86",
        is_9x: false,
        ver: (10, 0, 19045),
        expected: "10.0",
    },
    Ia32EraSpec {
        label: "Win11_WOW64",
        is_9x: false,
        ver: (10, 0, 22631),
        expected: "10.0",
    },
];

#[test]
fn verifies_win95_98_me_and_nt31_through_win11_ia32_and_x64() -> Result<(), ToolError> {
    let root = repo_root();
    let x64_eras: &[(&str, (u32, u32, u32), &str)] = &[
        ("WinXP_x64", (5, 2, 3790), "5.2"),
        ("Vista_x64", (6, 0, 6002), "6.0"),
        ("Win7_x64", (6, 1, 7601), "6.1"),
        ("Win8_x64", (6, 2, 9200), "6.2"),
        ("Win8.1_x64", (6, 3, 9600), "6.3"),
        ("Win10_x64", (10, 0, 19045), "10.0"),
        ("Win11_x64", (10, 0, 22631), "10.0"),
    ];

    for tc in x86_toolchains() {
        let pe32 = std::fs::read(root.join(format!("build/{tc}/x86_32/WINCMD32.EXE")))?;
        let pe64 = std::fs::read(root.join(format!("build/{tc}/x86_64/WINCMD64.EXE")))?;

        for spec in IA32_ERAS {
            let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
            shared.borrow_mut().write_file(
                &format!("C:{BS}probe.txt"),
                &[b'E', b'R', b'A', b'_', b'O', b'K', 13, 10],
            );
            let mut vm = X86PeVm::from_pe_bytes(
                &pe32,
                &format!("/C VER & DIR C:{BS} & TYPE C:{BS}probe.txt"),
                &[],
                shared,
            )?;
            vm.set_os_era(spec.is_9x, spec.ver)?;
            let res = vm.run_with_coverage(4_000_000, false)?;
            assert_eq!(
                res.exit_code, 0,
                "{tc} {} exit (out={})",
                spec.label, res.stdout
            );
            assert!(
                res.stdout.contains(spec.expected) && res.stdout.contains("ERA_OK"),
                "{tc} {} expected `{}` + `ERA_OK`, got `{}`",
                spec.label,
                spec.expected,
                res.stdout
            );
        }

        for (label, ver_tuple, expected_sub) in x64_eras {
            let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
            shared.borrow_mut().write_file(
                &format!("C:{BS}probe64.txt"),
                &[b'X', b'6', b'4', b'_', b'O', b'K', 13, 10],
            );
            let mut vm = X86PeVm::from_pe_bytes(
                &pe64,
                &format!("/C VER & TYPE C:{BS}probe64.txt"),
                &[],
                shared,
            )?;
            vm.set_os_era(false, *ver_tuple)?;
            let res = vm.run_with_coverage(4_000_000, false)?;
            assert_eq!(res.exit_code, 0, "{tc} {label} exit (out={})", res.stdout);
            assert!(
                res.stdout.contains(expected_sub) && res.stdout.contains("X64_OK"),
                "{tc} {label} expected `{expected_sub}` + `X64_OK`, got `{}`",
                res.stdout
            );
        }
    }
    Ok(())
}

#[test]
fn verifies_arm32_wince_winrt8_win81_win10_and_arm64_win10_win11() -> Result<(), ToolError> {
    let root = repo_root();
    let v4_path = root.join("build/fasmarm/arm32/WINCMD_ARMV4.EXE");
    if v4_path.is_file() {
        let pe_v4 = std::fs::read(v4_path)?;
        let shared = Rc::new(RefCell::new(SharedWinEnv::new(true)));
        let mut vm = Arm32Vm::from_pe_bytes(&pe_v4, "/C VER", &[], shared)?;
        let res = vm.run(2_000_000)?;
        assert_eq!(res.exit_code, 0, "ARMv4 WinCE exit");
    }

    for rel in [
        "build/fasmarm/arm32/WINCMD_ARM32.EXE",
        "build/llvm/arm32/WINCMD_ARM32.EXE",
    ] {
        let p = root.join(rel);
        if !p.is_file() {
            continue;
        }
        let pe = std::fs::read(p)?;
        for ver in [(6, 2, 9200), (6, 3, 9600), (10, 0, 19045)] {
            let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
            let mut vm = Arm32Vm::from_pe_bytes(&pe, "/C VER", &[], shared)?;
            vm.os.os_version = ver;
            let res = vm.run(2_000_000)?;
            assert_eq!(res.exit_code, 0, "{rel} {ver:?} exit");
        }
    }

    for rel in [
        "build/fasmarm/arm64/WINCMD_ARM64.EXE",
        "build/llvm/arm64/WINCMD_ARM64.EXE",
    ] {
        let p = root.join(rel);
        if !p.is_file() {
            continue;
        }
        let pe = std::fs::read(p)?;
        for ver in [(10, 0, 19045), (10, 0, 22631)] {
            let shared = Rc::new(RefCell::new(SharedWinEnv::new(false)));
            let mut vm = Arm64Vm::from_pe_bytes(&pe, "/C VER", &[], shared)?;
            vm.os.os_version = ver;
            let res = vm.run(2_000_000)?;
            assert_eq!(res.exit_code, 0, "{rel} {ver:?} exit");
        }
    }
    Ok(())
}
