//! Unit-level 8086 instruction matrix, DOS VFS handle, MCB, and `emu-cov` CLI tests.

use emu_cov::{DosEra, DosVm, run_cli};
use std::fs;
use wincmd_diag::ToolError;

#[test]
fn executes_8086_alu_branches_strings_dos_syscalls_and_mcb_alloc() -> Result<(), ToolError> {
    let mut prog = vec![
        0xB4, 0x30, 0xCD, 0x21, // Get DOS version
        0xBB, 0x00, 0x01, 0xB4, 0x4A, 0xCD, 0x21, // Resize PSP block to 0x100 paras
        0xBB, 0x10, 0x00, 0xB4, 0x48, 0xCD, 0x21, // Alloc 0x10 paras
        0x8E, 0xC0, 0xB4, 0x49, 0xCD, 0x21, // Free ES
        0xBA, 0x30, 0x01, 0xB4, 0x09, 0xCD, 0x21, // Print $-string at 0x0130
        0xB8, 0x07, 0x4C, 0xCD, 0x21, // Exit(7)
    ];
    prog.resize(0x30, 0x90);
    prog.extend_from_slice(b"HI$");

    for (era_str, expected_era) in [
        ("1.25", DosEra::Dos125),
        ("2.00", DosEra::Dos200),
        ("4.00", DosEra::Dos400),
        ("7.10", DosEra::Dos710),
    ] {
        assert_eq!(DosEra::parse(era_str), Some(expected_era));
        let mut vm = DosVm::new(expected_era);
        vm.load_com(&prog, " /C VER", &[("PATH", "A:")])?;
        let res = vm.run(1000)?;
        assert_eq!(res.exit_code, 7);
        assert_eq!(res.stdout, b"HI");
    }
    assert_eq!(DosEra::parse("invalid"), None);
    Ok(())
}

#[test]
fn exercises_full_8086_instruction_matrix_and_traps() -> Result<(), ToolError> {
    let code: Vec<u8> = vec![
        0x06, 0x07, 0x0E, 0x1F, 0x16, 0x17, 0x1E, 0x1F, // seg push/pop
        0xB8, 0x04, 0x00, // mov ax, 4
        0xB9, 0x02, 0x00, // mov cx, 2
        0x40, 0x48, // inc ax; dec ax
        0x50, 0x58, // push ax; pop ax
        0x91, 0x91, // xchg ax, cx twice
        0x98, 0x99, 0x9C, 0x9D, // cbw, cwd, pushf, popf
        0x04, 0x01, 0x2C, 0x01, // add al, 1; sub al, 1
        0x05, 0x01, 0x00, 0x2D, 0x01, 0x00, // add ax, 1; sub ax, 1
        0x0C, 0x02, 0x24, 0xFF, 0x34, 0x02, // or/and/xor al
        0x0D, 0x02, 0x00, 0x25, 0xFF, 0xFF, 0x35, 0x02, 0x00, // or/and/xor ax
        0x3C, 0x04, 0x3D, 0x04, 0x00, // cmp al, 4; cmp ax, 4
        0x74, 0x02, 0xB0, 0xFF, // jz +2
        0x75, 0x00, // jnz +0 (not taken)
        0xD1, 0xE0, 0xD1, 0xE8, 0xD1, 0xF8, // shl ax, 1; shr ax, 1; sar ax, 1
        0xD1, 0xC0, 0xD1, 0xC8, 0xD1, 0xD0, 0xD1, 0xD8, // rol/ror/rcl/rcr ax, 1
        0xD0, 0xE0, 0xD0, 0xE8, 0xD0, 0xF8, 0xD0, 0xC0, 0xD0, 0xC8, 0xD0, 0xD0, 0xD0, 0xD8, 0xF7,
        0xE1, // mul cx
        0xF7, 0xF1, // div cx
        0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, // flag ops
        0xBE, 0x00, 0x02, 0xBF, 0x10, 0x02, 0xB9, 0x02, 0x00, 0xF3, 0xA4, // rep movsb
        0xCD, 0x20, // int 20h
    ];
    let mut vm = DosVm::new(DosEra::Dos400);
    vm.load_com(&code, "", &[])?;
    let res = vm.run(5000)?;
    assert_eq!(res.exit_code, 0);

    let lcov = vm.coverage.to_lcov("matrix.asm");
    assert!(lcov.contains("BRDA:"));
    vm.coverage.verify_pc_coverage("empty", &[], 10_000)?;
    let first_pc = u32::try_from(DosVm::lin(DosVm::DEFAULT_PSP_SEG, 0x0100)).unwrap_or(0);
    vm.coverage
        .verify_pc_coverage("matrix", &[first_pc], 10_000)?;
    assert!(
        vm.coverage
            .verify_pc_coverage("matrix", &[first_pc, 0x9_9999], 10_000)
            .is_err()
    );

    let div0 = [0x31, 0xC9, 0xF7, 0xF1];
    let mut vm_div = DosVm::new(DosEra::Dos400);
    vm_div.load_com(&div0, "", &[])?;
    assert!(vm_div.run(100).is_err());

    let infloop = [0xEB, 0xFE];
    let mut vm_inf = DosVm::new(DosEra::Dos400);
    vm_inf.load_com(&infloop, "", &[])?;
    assert!(vm_inf.run(10).is_err());

    assert!(vm_inf.load_com(&vec![0_u8; 65_300], "", &[]).is_err());
    Ok(())
}

#[test]
fn vfs_file_handles_and_cli_execution() -> Result<(), ToolError> {
    let mut code = vec![
        0xBA, 0x40, 0x01, 0x31, 0xC9, 0xB4, 0x3C, 0xCD, 0x21, 0x89, 0xC3, 0xBA, 0x48, 0x01, 0xB9,
        0x02, 0x00, 0xB4, 0x40, 0xCD, 0x21, 0xB4, 0x3E, 0xCD, 0x21, 0xBA, 0x40, 0x01, 0xB8, 0x00,
        0x3D, 0xCD, 0x21, 0x89, 0xC3, 0xBA, 0x50, 0x01, 0xB9, 0x02, 0x00, 0xB4, 0x3F, 0xCD, 0x21,
        0xBB, 0x01, 0x00, 0xB4, 0x40, 0xCD, 0x21, 0xB8, 0x00, 0x4C, 0xCD, 0x21,
    ];
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[b'T', b'.', b'T', b'X', b'T', 0, 0, 0, b'O', b'K']);

    let tmp = std::env::temp_dir().join("wincmd_emu_cov_cli_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let com_file = tmp.join("test.com");
    let lcov_file = tmp.join("lcov.info");
    fs::write(&com_file, &code)?;
    let com_s = com_file.to_string_lossy().into_owned();
    let lcov_s = lcov_file.to_string_lossy().into_owned();

    let mut out = Vec::new();
    let args = [
        "emu-cov", "--com", &com_s, "--era", "4.00", "--args", " /C DIR", "--lcov", &lcov_s,
    ];
    let res = run_cli(args, &mut out)?;
    assert_eq!(res.stdout, b"OK");
    assert!(lcov_file.is_file());

    assert!(run_cli(["emu-cov"], &mut out).is_err());
    assert!(run_cli(["emu-cov", "--com"], &mut out).is_err());
    assert!(run_cli(["emu-cov", "--era", "99.9"], &mut out).is_err());
    assert!(run_cli(["emu-cov", "--bogus", "1"], &mut out).is_err());

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}
