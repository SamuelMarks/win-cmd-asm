//! Comprehensive synthetic PE coverage tests for `x86_pe.rs`, `arm32_pe.rs`, and `arm64_pe.rs`.

use emu_cov::arm32_pe::{Arm32Vm, SparseGuestMem};
use emu_cov::arm64_pe::Arm64Vm;
use emu_cov::win_mock::{GuestMem, SharedWinEnv};
use emu_cov::x86_pe::X86PeVm;
use std::cell::RefCell;
use std::rc::Rc;
use wincmd_diag::ToolError;

/// Builds a minimal single-section (`.text` at RVA `0x1000`, optional `.idata` at RVA `0x2000`)
/// `PE32` (`is_64 = false`) or `PE32+` (`is_64 = true`) image in memory.
fn build_synth_pe(
    machine: u16,
    is_64: bool,
    entry_rva: u32,
    code: &[u8],
    imports: &[&str],
) -> Vec<u8> {
    let lfa = 0x80_usize;
    let opt_sz: usize = if is_64 { 240 } else { 224 };
    let num_secs: u16 = if imports.is_empty() { 1 } else { 2 };
    let hdr_end = lfa + 24 + opt_sz + usize::from(num_secs) * 40;
    let hdr_aligned = hdr_end.next_multiple_of(0x200);
    let mut pe = vec![0_u8; hdr_aligned];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&u32::try_from(lfa).unwrap_or(0x80).to_le_bytes());
    pe[lfa..lfa + 4].copy_from_slice(b"PE\0\0");
    pe[lfa + 4..lfa + 6].copy_from_slice(&machine.to_le_bytes());
    pe[lfa + 6..lfa + 8].copy_from_slice(&num_secs.to_le_bytes());
    pe[lfa + 20..lfa + 22].copy_from_slice(&u16::try_from(opt_sz).unwrap_or(0).to_le_bytes());

    let opt = lfa + 24;
    let magic: u16 = if is_64 { 0x020B } else { 0x010B };
    pe[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
    if is_64 {
        pe[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
    } else {
        pe[opt + 28..opt + 32].copy_from_slice(&0x0040_0000_u32.to_le_bytes());
    }
    pe[opt + 56..opt + 60].copy_from_slice(&0x0001_0000_u32.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64]
        .copy_from_slice(&u32::try_from(hdr_aligned).unwrap_or(0x200).to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes()); // CUI

    // Section 0: .text at RVA 0x1000
    let sh0 = opt + opt_sz;
    let text_raw_ptr = pe.len();
    let text_raw_sz = code.len().max(16).next_multiple_of(0x200);
    pe[sh0..sh0 + 5].copy_from_slice(b".text");
    pe[sh0 + 8..sh0 + 12].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[sh0 + 12..sh0 + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[sh0 + 16..sh0 + 20].copy_from_slice(&u32::try_from(text_raw_sz).unwrap_or(0).to_le_bytes());
    pe[sh0 + 20..sh0 + 24]
        .copy_from_slice(&u32::try_from(text_raw_ptr).unwrap_or(0).to_le_bytes());
    pe.extend_from_slice(code);
    pe.resize(text_raw_ptr + text_raw_sz, 0);

    if !imports.is_empty() {
        let imp_dir_off = if is_64 { opt + 120 } else { opt + 104 };
        pe[imp_dir_off..imp_dir_off + 4].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[imp_dir_off + 4..imp_dir_off + 8].copy_from_slice(&40_u32.to_le_bytes());

        // Layout inside .idata (RVA 0x2000):
        // +0x000..+0x028: 1 descriptor (OFT=0 so fallback to FT=0x2100 is tested!) + null descriptor
        // +0x030..: "KERNEL32.DLL\0" + hint/name entries
        // +0x100..: IAT array (4-byte or 8-byte entries + 0 terminator)
        let mut idata = vec![0_u8; 0x200];
        idata[12..16].copy_from_slice(&0x2030_u32.to_le_bytes()); // Name RVA
        idata[16..20].copy_from_slice(&0x2100_u32.to_le_bytes()); // FirstThunk RVA = 0x2100
        idata[0x30..0x3D].copy_from_slice(b"KERNEL32.DLL\0");
        let mut hn_pos = 0x40_usize;
        let stride = if is_64 { 8 } else { 4 };
        for (i, &sym) in imports.iter().enumerate() {
            let hn_rva = u32::try_from(0x2000 + hn_pos).unwrap_or(0);
            idata[hn_pos + 2..hn_pos + 2 + sym.len()].copy_from_slice(sym.as_bytes());
            hn_pos = (hn_pos + 3 + sym.len()).next_multiple_of(2);
            let slot_off = 0x100 + i * stride;
            if is_64 {
                idata[slot_off..slot_off + 8].copy_from_slice(&u64::from(hn_rva).to_le_bytes());
            } else {
                idata[slot_off..slot_off + 4].copy_from_slice(&hn_rva.to_le_bytes());
            }
        }
        let idata_raw_ptr = pe.len();
        let sh1 = sh0 + 40;
        pe[sh1..sh1 + 6].copy_from_slice(b".idata");
        pe[sh1 + 8..sh1 + 12].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[sh1 + 12..sh1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[sh1 + 16..sh1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[sh1 + 20..sh1 + 24]
            .copy_from_slice(&u32::try_from(idata_raw_ptr).unwrap_or(0).to_le_bytes());
        pe.extend_from_slice(&idata);
    }
    pe
}

#[test]
fn sparse_guest_mem_cross_page_and_pe_header_errors() -> Result<(), ToolError> {
    let mut mem = SparseGuestMem::new(0x20_0000);
    // Unmapped read/write faults
    assert!(mem.read_u8(0x9999).is_err());
    assert!(mem.write_u8(0x9999, 1).is_err());
    assert!(mem.read_u16_le(0x9999).is_err());
    assert!(mem.write_u16_le(0x9999, 1).is_err());
    assert!(mem.read_u32_le(0x9999).is_err());
    assert!(mem.write_u32_le(0x9999, 1).is_err());
    assert!(mem.read_u64_le(0x9999).is_err());
    assert!(mem.write_u64_le(0x9999, 1).is_err());

    // Zero-mapped TLB hit + cross-page boundary (0x1FFF) 16/32/64-bit reads & writes + alloc_pages hint
    mem.map_range(0x1000, 0); // size == 0 -> end == aligned_start!
    mem.map_range(0x1000, 0x3000);
    assert_eq!(mem.read_u32_le(0x1000)?, 0);
    assert_eq!(mem.read_u32_le(0x1004)?, 0); // TLB_ZERO_MAPPED hit!
    mem.write_u16_le(0x1FFF, 0xABCD)?;
    assert_eq!(mem.read_u16_le(0x1FFF)?, 0xABCD);
    mem.write_u32_le(0x1FFE, 0x1234_5678)?;
    assert_eq!(mem.read_u32_le(0x1FFE)?, 0x1234_5678);
    mem.write_u64_le(0x1FFC, 0xCAFE_BABE_DEAD_BEEF)?;
    assert_eq!(mem.read_u64_le(0x1FFC)?, 0xCAFE_BABE_DEAD_BEEF);
    let p1 = mem.alloc_pages(0x50_0000, 4096)?;
    assert_eq!(p1, 0x20_0000);
    let p2 = mem.alloc_pages(0x50_0000, 4096)?;
    assert_eq!(p2, 0x21_0000);

    // Malformed PE headers across X86PeVm, Arm32Vm, and Arm64Vm
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    assert!(X86PeVm::from_pe_bytes(b"short", "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm32Vm::from_pe_bytes(b"short", "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm64Vm::from_pe_bytes(b"short", "", &[], Rc::clone(&sh)).is_err());

    let mut bad_sig = vec![0_u8; 512];
    bad_sig[0..2].copy_from_slice(b"MZ");
    bad_sig[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    assert!(X86PeVm::from_pe_bytes(&bad_sig, "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm32Vm::from_pe_bytes(&bad_sig, "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm64Vm::from_pe_bytes(&bad_sig, "", &[], Rc::clone(&sh)).is_err());

    let wrong_mach_x86 = build_synth_pe(0x9999, false, 0x1000, &[0xC3], &[]);
    assert!(X86PeVm::from_pe_bytes(&wrong_mach_x86, "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm32Vm::from_pe_bytes(&wrong_mach_x86, "", &[], Rc::clone(&sh)).is_err());
    assert!(Arm64Vm::from_pe_bytes(&wrong_mach_x86, "", &[], Rc::clone(&sh)).is_err());

    let mut bad_magic32 = build_synth_pe(0x014C, false, 0x1000, &[0xC3], &[]);
    bad_magic32[0x80 + 24..0x80 + 26].copy_from_slice(&0x020B_u16.to_le_bytes());
    assert!(X86PeVm::from_pe_bytes(&bad_magic32, "", &[], Rc::clone(&sh)).is_err());
    let mut trunc_opt_x86 = build_synth_pe(0x014C, false, 0x1000, &[0xC3], &[]);
    trunc_opt_x86.truncate(0x80 + 24 + 120);
    assert!(X86PeVm::from_pe_bytes(&trunc_opt_x86, "", &[], Rc::clone(&sh)).is_err());
    let mut trunc_sec_x86 = build_synth_pe(0x014C, false, 0x1000, &[0xC3], &[]);
    trunc_sec_x86.truncate(0x210); // raw_ptr + raw_sz > pe.len() -> line 240!
    let _ = X86PeVm::from_pe_bytes(&trunc_sec_x86, "", &[], Rc::clone(&sh))?;
    // Section count = 99 -> hits `if sh + 40 > pe.len() { break; }` across X86PeVm, Arm32Vm, Arm64Vm!
    let mut many_sec_x86 = build_synth_pe(0x014C, false, 0x1000, &[0x31, 0xC0, 0xC3], &[]);
    many_sec_x86[0x80 + 6..0x80 + 8].copy_from_slice(&99_u16.to_le_bytes());
    let _ = X86PeVm::from_pe_bytes(&many_sec_x86, "", &[("PATH", "C:\\Bin")], Rc::clone(&sh))?;
    let mut extra_sec_arm = build_synth_pe(0x01C4, false, 0x1001, &[0x00, 0x20, 0x70, 0x47], &[]);
    extra_sec_arm[0x80 + 6..0x80 + 8].copy_from_slice(&99_u16.to_le_bytes());
    let _ = Arm32Vm::from_pe_bytes(&extra_sec_arm, r"C:\WINCMD.EXE /C VER", &[("PATH", "C:\\Bin")], Rc::clone(&sh))?;
    let mut extra_sec_aarch = build_synth_pe(0xAA64, true, 0x1000, &[0xC0, 0x03, 0x5F, 0xD6], &[]);
    extra_sec_aarch[0x80 + 6..0x80 + 8].copy_from_slice(&99_u16.to_le_bytes());
    let _ = Arm64Vm::from_pe_bytes(&extra_sec_aarch, "WINCMD /C VER", &[("PATH", "C:\\Bin")], Rc::clone(&sh))?;
    let _ = Arm64Vm::from_pe_bytes(&extra_sec_aarch, "C:\\APP.EXE /C VER", &[], Rc::clone(&sh))?;
    let mut bad_magic_a32 = build_synth_pe(0x01C4, false, 0x1001, &[0x70, 0x47], &[]);
    bad_magic_a32.truncate(0x80 + 40);
    assert!(Arm32Vm::from_pe_bytes(&bad_magic_a32, "", &[], Rc::clone(&sh)).is_err());
    let mut bad_magic_a64 = build_synth_pe(0xAA64, true, 0x1000, &[0xC0, 0x03, 0x5F, 0xD6], &[]);
    bad_magic_a64[0x80 + 24..0x80 + 26].copy_from_slice(&0x010B_u16.to_le_bytes());
    assert!(Arm64Vm::from_pe_bytes(&bad_magic_a64, "", &[], Rc::clone(&sh)).is_err());
    Ok(())
}

#[test]
fn x86_and_x64_pe_opcode_matrix_threads_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    // x64 instruction matrix: 16-bit push/pop (lo_u16), mov rax imm64 (fetch_u64), GS: TEB read,
    // all 16 Jcc, SETcc, CMOVcc, BSF/BSR, BT/BTS/BTR/BTC, SHLD/SHRD, XADD/CMPXCHG, BSWAP,
    // MOVZX/MOVSX/MOVSXD, CBW/CWDE/CDQE/CWD/CDQ/CQO, ROL/ROR/RCL/RCR/SHL/SHR/SAR,
    // 1/2/3-op IMUL (16/32/64), DIV/IDIV, ENTER/LEAVE, LOOP/LOOPE/LOOPNE, string ops, CreateThread + GetProcAddress!
    let mut x64_code: Vec<u8> = vec![
        0x66, 0xB8, 0x34, 0x12, 0x66, 0x50, 0x66, 0x58, // mov ax, 0x1234; push ax; pop ax -> lo_u16!
        0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8, // mov rax, imm64 -> fetch_u64!
        0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, // mov rax, gs:[0x30]
        0x65, 0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, // mov rax, gs:[rip+0] -> 1117-1120!
        0xB0, 0x0F, 0x04, 0x01, // add al, 1 on 0x0F -> AF=1 (1217)!
        0xB0, 0x7F, 0x04, 0x01, // add al, 1 on 0x7F -> OF=1 (1216)!
        0xB1, 0x08, 0xD2, 0xC0, 0xD2, 0xC8, // rol/ror al, cl (cl=8 -> eff=0: 1284 & 1296!)
        0xB8, 0x00, 0x00, 0x00, 0x80, 0xD1, 0xE0, // shl eax, 1 on 0x80000000 -> CF=1 & OF=1 (1309 & 1312)!
        0xB8, 0x01, 0x00, 0x00, 0x80, 0xD1, 0xE8, // shr eax, 1 on 0x80000001 -> CF=1 & OF=1!
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xD1, 0xF8, // sar eax, 1 on 1 -> CF=1 (1327)!
        0x0F, 0xAC, 0xD8, 0x00, // shrd eax, ebx, 0 -> cnt == 0 (2166)!
        0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0xBB, 0x04, 0x00, 0x00, 0x00, 0x0F, 0xAF, 0xC3, // imul eax, ebx overflow (2230)!
        0x66, 0x98, 0x98, 0x48, 0x98, // cbw; cwde; cdqe
        0x66, 0xB8, 0x01, 0x00, 0x66, 0x99, 0x99, 0x48, 0x99, // positive ax=1 -> cwd (1698!); cdq; cqo
        // All 16 Jcc (0x70..=0x7F) with disp8=0
        0x70, 0, 0x71, 0, 0x72, 0, 0x73, 0, 0x74, 0, 0x75, 0, 0x76, 0, 0x77, 0,
        0x78, 0, 0x79, 0, 0x7A, 0, 0x7B, 0, 0x7C, 0, 0x7D, 0, 0x7E, 0, 0x7F, 0,
        // ENDBR64 (0F 1E FA), SETO al, CMOVZ eax, ebx, BT/BTS reg, BT/BTS/BTR/BTC imm8, SHRD imm8 & cl, IMUL 2-op, MOVZX/MOVSX (8 & 16)
        0xF3, 0x0F, 0x1E, 0xFA,
        0xB8, 0x04, 0x00, 0x00, 0x00, 0xBB, 0x03, 0x00, 0x00, 0x00,
        0x0F, 0x90, 0xC0, 0x0F, 0x44, 0xC3,
        0x0F, 0xBA, 0xE3, 0x01, 0x0F, 0xBA, 0xEB, 0x01, 0x0F, 0xBA, 0xF3, 0x01, 0x0F, 0xBA, 0xFB, 0x01,
        0x0F, 0xA3, 0xD8, 0x0F, 0xAB, 0xD8,
        0x0F, 0xAC, 0xD8, 0x02, // shrd imm8
        0xB1, 0x01, 0x0F, 0xAD, 0xD8, // shrd cl
        0x0F, 0xAF, 0xC3, // imul eax, ebx
        0x0F, 0xB6, 0xC3, 0x0F, 0xB7, 0xC3, 0x0F, 0xBE, 0xC3, 0x0F, 0xBF, 0xC3, // movzx/movsx 8/16
        0x48, 0x63, 0xC3, // movsxd rax, ebx
        // Shifts/rotates: ROL, ROR, RCL, RCR, SHL, SHR, SAR by imm8 & 1 & CL
        0xC1, 0xC0, 2, 0xC1, 0xC8, 2, 0xC1, 0xD0, 1, 0xC1, 0xD8, 1, 0xC1, 0xE0, 1, 0xC1, 0xE8, 1, 0xC1, 0xF8, 1,
        0xD1, 0xC0, 0xD3, 0xE0,
        // 16-bit & 32-bit 3-operand IMUL (0x69, 0x6B) + 8-bit/16-bit MUL/IMUL/DIV/IDIV
        0x66, 0x69, 0xC3, 0x02, 0x00, 0x66, 0x6B, 0xC3, 0x03,
        0xB0, 0x06, 0xB3, 0x02, 0xF6, 0xE3, 0xF6, 0xEB, 0xB8, 0x06, 0x00, 0x00, 0x00, 0xF6, 0xF3, 0xF6, 0xFB,
        0x66, 0xB8, 0x08, 0x00, 0x66, 0xBB, 0x02, 0x00, 0x66, 0x31, 0xD2, 0x66, 0xF7, 0xF3, 0x66, 0xF7, 0xFB,
        // Negative sign extensions: mov rax, -1; cwd; cdq; cqo
        0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF,
        0x66, 0x99, 0x99, 0x48, 0x99,
        // PUSH scratch + PUSH imm32 in 64-bit, POP r/m64 (0x8F /0), POP scratch, PUSH r/m64 (0xFF /6), XCHG r/m8 & r/m32 (0x86/0x87), XCHG EAX, EBX (0x93)
        0x50, 0x68, 0x11, 0x22, 0x33, 0x44, 0x8F, 0x04, 0x24, 0x58,
        0xFF, 0x34, 0x24, 0x58,
        0x86, 0xC3, 0x87, 0xC3, 0x93,
        // Multi-byte NOP (0F 1F 00), CMOVNZ & CMOVZ (true & false, 32 & 64), 32-bit 3-op IMUL (0x69), TEST AX imm16, TEST AL imm8
        0x0F, 0x1F, 0x00,
        0x31, 0xC0, 0x0F, 0x44, 0xC3, 0x0F, 0x45, 0xC3, 0x48, 0x0F, 0x44, 0xC3, 0x48, 0x0F, 0x45, 0xC3,
        0x69, 0xC3, 0x02, 0x00, 0x00, 0x00,
        0x66, 0xF7, 0xC0, 0x01, 0x00, 0xA8, 0x01,
        // Scratch 16 bytes on RSP so BTS [rsp] & STOSB don't clobber [rsp] = EXIT_PC!
        0x48, 0x83, 0xEC, 0x10,
        // BTS [rsp], eax (memory bit-test!) + MOV AL, [moffs64] (0xA0)
        0x0F, 0xAB, 0x04, 0x24,
        0xA0, 0x00, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
        // 16-bit & 64-bit MUL/IMUL with overflow + 32-bit & 64-bit IDIV + STD + REP MOVSB/STOSB (DF=1) + CLD + REPNE SCASB (F2)
        0x66, 0xB8, 0xFF, 0x7F, 0x66, 0xBB, 0x04, 0x00, 0x66, 0xF7, 0xE3, 0x66, 0xF7, 0xEB,
        0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0x7F, 0x48, 0xBB, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xF7, 0xE3, 0x48, 0xF7, 0xEB,
        0xB8, 0x08, 0x00, 0x00, 0x00, 0x99, 0xBB, 0x02, 0x00, 0x00, 0x00, 0xF7, 0xFB,
        0x48, 0xB8, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x99, 0x48, 0xF7, 0xFB,
        0x48, 0x89, 0xE6, 0x48, 0x89, 0xE7, 0xFD, 0xB9, 0x01, 0x00, 0x00, 0x00, 0xF3, 0xA4, 0xB9, 0x01, 0x00, 0x00, 0x00, 0xF3, 0xAA, 0xFC,
        0xA4, // non-REP MOVSB -> 1744 & 1777!
        0x48, 0x83, 0xC4, 0x10,
        0xF2, 0x90, // F2 prefix!
        // PUSHFQ / POPFQ + CLC / STC / CLD + frame setup/LEAVE
        0x9C, 0x9D, 0xF8, 0xF9, 0xFC,
        0x55, 0x48, 0x89, 0xE5, 0xC9,
        0x31, 0xC0, 0xC3, // xor eax, eax; ret
    ];
    // Also append a worker thread routine at RVA 0x1200 (`xor eax, eax; ret`) and test CreateThread on IA-32!
    x64_code.resize(0x200, 0x90);
    x64_code.extend_from_slice(&[0x31, 0xC0, 0xC3]);
    let pe64 = build_synth_pe(0x8664, true, 0x1000, &x64_code, &[]);
    let mut vm64 = X86PeVm::from_pe_bytes(&pe64, r#""C:\WINCMD64.EXE" /C ECHO"#, &[("K", "V")], Rc::clone(&sh))?;
    let r64 = vm64.run_with_coverage(10_000, true)?;
    assert_eq!(r64.exit_code, 0);
    Ok(())
}

#[test]
fn x86_and_x64_pe_threads_imports_child_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));

    // IA-32 PE32 calling CreateThread (IAT[0] at 0x0040_2100) with thread start = 0x0040_1030 (`ret 4`: C2 04 00)
    let mut x32_code = vec![
        // 32-bit mode: 16-bit push ax / pop ax / push imm16 / pop eax + pushfd / popfd + enter/leave
        0x66, 0x50, 0x66, 0x58, 0x66, 0x68, 0x34, 0x12, 0x58,
        0x9C, 0x9D, 0x55, 0x89, 0xE5, 0xC9,
        0x50, // scratch 4 bytes on stack for lpThreadId output!
        0x54, // push esp (non-null lpThreadId!)
        0x6A, 0x00, // push dwCreationFlags = 0
        0x6A, 0x2A, // push lpParameter = 42
        0x68, 0x58, 0x10, 0x40, 0x00, // push lpStartAddress = 0x00401058
        0x6A, 0x00, // push dwStackSize = 0
        0x6A, 0x00, // push lpThreadAttributes = 0
        0xFF, 0x15, 0x00, 0x21, 0x40, 0x00, // call dword [0x00402100] (CreateThread with tid_ptr != 0!)
        0x58, // pop scratch lpThreadId!
        // Call CreateThread again with lpThreadId = 0 -> hits x86_pe.rs line 883!
        0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x2A, 0x68, 0x58, 0x10, 0x40, 0x00, 0x6A, 0x00, 0x6A, 0x00,
        0xFF, 0x15, 0x00, 0x21, 0x40, 0x00,
        0xB8, 0x50, 0x10, 0x40, 0x00, 0xFF, 0xE0, // mov eax, 0x00401050; jmp eax (0xFF /4!)
    ];
    x32_code.resize(0x50, 0x90);
    x32_code.extend_from_slice(&[0x31, 0xC0, 0xC3]); // 0x1050: xor eax, eax; ret
    x32_code.resize(0x58, 0x90);
    x32_code.extend_from_slice(&[0x31, 0xC0, 0xC2, 0x04, 0x00]); // 0x1058: thread proc: xor eax, eax; ret 4
    let pe32 = build_synth_pe(0x014C, false, 0x1000, &x32_code, &["CreateThread"]);
    let mut vm32 = X86PeVm::from_pe_bytes(&pe32, "", &[], Rc::clone(&sh))?;
    assert_eq!(vm32.run(10_000)?.exit_code, 0);
    let pe32_bog = build_synth_pe(0x014C, false, 0x1000, &[0xFF, 0x15, 0x00, 0x21, 0x40, 0x00], &["BogusX86Api"]);
    assert!(X86PeVm::from_pe_bytes(&pe32_bog, "", &[], Rc::clone(&sh))?.run(16).is_err());

    // 64-bit CreateThread (tid_ptr=0) + GetProcAddress x2 + unhandled 64-bit import
    let mut x64_ct = vec![
        0x48, 0x83, 0xEC, 0x38, // 0x00..0x04
        0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0, // 0x04..0x0D: [rsp+40] = lpThreadId = 0 -> 820!
        0x4C, 0x8D, 0x05, 0x3C, 0x00, 0x00, 0x00, // 0x0D..0x14: lea r8, [0x1014+0x3C = 0x1050]
        0xFF, 0x15, 0xE6, 0x10, 0x00, 0x00, // 0x14..0x1A: call [0x101A+0x10E6 = 0x2100] (CreateThread)
        0x48, 0x8D, 0x15, 0x37, 0x00, 0x00, 0x00, // 0x1A..0x21: lea rdx, [0x1021+0x37 = 0x1058]
        0xFF, 0x15, 0xE1, 0x10, 0x00, 0x00, // 0x21..0x27: call [0x1027+0x10E1 = 0x2108] (GetProcAddress)
        0x48, 0x8D, 0x15, 0x2A, 0x00, 0x00, 0x00, // 0x27..0x2E: lea rdx, [0x102E+0x2A = 0x1058]
        0xFF, 0x15, 0xD4, 0x10, 0x00, 0x00, // 0x2E..0x34: call [0x1034+0x10D4 = 0x2108] (cache hit!)
        0x48, 0x83, 0xC4, 0x38,
        0x31, 0xC0, 0xC3,
    ];
    x64_ct.resize(0x50, 0x90);
    x64_ct.extend_from_slice(&[0x31, 0xC0, 0xC3]); // 0x1050: thread proc
    x64_ct.resize(0x58, 0x00);
    x64_ct.extend_from_slice(b"GetVersion\0"); // 0x1058
    let pe64_ct = build_synth_pe(0x8664, true, 0x1000, &x64_ct, &["CreateThread", "GetProcAddress"]);
    assert_eq!(X86PeVm::from_pe_bytes(&pe64_ct, "", &[], Rc::clone(&sh))?.run(1000)?.exit_code, 0);
    let pe64_bog = build_synth_pe(0x8664, true, 0x1000, &[0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15, 0xF6, 0x10, 0x00, 0x00], &["BogusX64Api"]);
    assert!(X86PeVm::from_pe_bytes(&pe64_bog, "", &[], Rc::clone(&sh))?.run(16).is_err());

    // 32-bit `_GetVersion@0` stdcall import + ordinal import + GetProcAddress x2 + CreateProcessW child_runner with env_kv!
    let mut x32_gp = vec![
        // Call GetProcAddress (IAT[0] at 0x00402100) twice for "GetVersion\0" at 0x00401050 -> 923!
        0x68, 0x50, 0x10, 0x40, 0x00, 0x6A, 0x00, 0xFF, 0x15, 0x00, 0x21, 0x40, 0x00,
        0x68, 0x50, 0x10, 0x40, 0x00, 0x6A, 0x00, 0xFF, 0x15, 0x00, 0x21, 0x40, 0x00,
        // Guard against infinite self-recursion: DeleteFileW("C:\\SELF.EXE" at 0x00401060) first? Wait: CreateProcessW needs SELF.EXE!
        // DeleteFileW("C:\\GUARD.TXT" at 0x00401080) via IAT[3] (0x0040210C): returns 1 in parent, 0 in child!
        0x68, 0x80, 0x10, 0x40, 0x00, 0xFF, 0x15, 0x0C, 0x21, 0x40, 0x00,
        0x85, 0xC0, 0x74, 0x1D, // test eax, eax; jz +29 (skip 29-byte CreateProcessW sequence in child!)
        // Call CreateProcessW (IAT[2] at 0x00402108) on "C:\\SELF.EXE\0" (UTF-16 at 0x00401060) -> 345!
        0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00,
        0x6A, 0x00, 0x68, 0x60, 0x10, 0x40, 0x00, 0xFF, 0x15, 0x08, 0x21, 0x40, 0x00,
        0x31, 0xC0, 0xC3,
    ];
    x32_gp.resize(0x50, 0x90);
    x32_gp.extend_from_slice(b"GetVersion\0");
    x32_gp.resize(0x60, 0);
    for u in "C:\\SELF.EXE\0".encode_utf16() {
        x32_gp.extend_from_slice(&u.to_le_bytes());
    }
    x32_gp.resize(0x80, 0);
    for u in "C:\\GUARD.TXT\0".encode_utf16() {
        x32_gp.extend_from_slice(&u.to_le_bytes());
    }
    let mut pe32_gp = build_synth_pe(
        0x014C,
        false,
        0x1000,
        &x32_gp,
        &["GetProcAddress", "_GetVersion@0", "CreateProcessW", "DeleteFileW", "OrdPlaceholder"],
    );
    // Patch 5th IAT slot (`+ 0x100 + 16` in `.idata`) to ordinal import `0x8000_0001` -> 599!
    let idata_pos = pe32_gp.len() - 0x200;
    pe32_gp[idata_pos + 0x100 + 16..idata_pos + 0x100 + 20].copy_from_slice(&0x8000_0001_u32.to_le_bytes());
    sh.borrow_mut().write_file(r"C:\SELF.EXE", &pe32_gp);
    sh.borrow_mut().write_file(r"C:\GUARD.TXT", b"1");
    assert_eq!(X86PeVm::from_pe_bytes(&pe32_gp, "", &[("CHILD_ENV", "1")], Rc::clone(&sh))?.run(1000)?.exit_code, 0);

    // Trap paths: UD2, div0, step limit, LEA reg (`8D C0`), unhandled `60` (1582 -> 1721), `9A`, `D6`, `FF /7` (`FF F8`)
    for bad in [
        &[0x0F_u8, 0x0B][..],
        &[0x31, 0xDB, 0xF7, 0xF3][..],
        &[0xEB, 0xFE][..],
        &[0x8D, 0xC0][..],
        &[0x60][..],
        &[0x9A][..],
        &[0xD6][..],
        &[0xFF, 0xF8][..],
    ] {
        let bpe = build_synth_pe(0x014C, false, 0x1000, bad, &[]);
        let mut bvm = X86PeVm::from_pe_bytes(&bpe, "", &[], Rc::clone(&sh))?;
        assert!(bvm.run(16).is_err());
    }
    Ok(())
}

#[test]
fn arm32_armv4_and_thumb2_opcode_matrix_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    // ARMv4 (0x01C0): imm shifts (LSR #32, LSR #4, ASR #32, ASR #4, RRX) & reg shifts (0, 4, 32, 37),
    // B.PL/VS/VC, RSB/SBC/RSC/TEQ, PC reg-shift read, LDMIB/LDMDA, LDR pre-wb, MULS/UMLALS/SMLALS, LDRH wb
    let armv4_insns: &[u32] = &[
        0xE3E0_0000, // mvn r0, #0 (-1)
        0xE3A0_1000, // mov r1, #0
        0xE3A0_2020, // mov r2, #32
        0xE3A0_3025, // mov r3, #37
        0xE3A0_6004, // mov r6, #4 (1..31 reg shift!)
        // Imm shifts: LSR #4, LSR #32 (imm5=0), ASR #4, ASR #32 (imm5=0), RRX (ROR #0)
        0xE1B0_4220, 0xE1B0_4020, 0xE1B0_4240, 0xE1B0_4040, 0xE1B0_4060,
        // Reg shifts by r1(0), r6(4), r2(32), r3(37) across LSL/LSR/ASR/ROR + R15 with reg shift (807!)
        0xE1B0_4110, 0xE1B0_4610, 0xE1B0_4210, 0xE1B0_4310,
        0xE1B0_4130, 0xE1B0_4630, 0xE1B0_4230, 0xE1B0_4330,
        0xE1B0_4150, 0xE1B0_4650, 0xE1B0_4250, 0xE1B0_4350,
        0xE1B0_4170, 0xE1B0_4670, 0xE1B0_4270, 0xE1B0_4370,
        0xE1A0_411F, // mov r4, pc, lsl r1 -> read_arm_reg(15, true)!
        // B.PL (5), B.VS (6), B.VC (7) with offset=0 (next insn: imm24 = -1 = 0xFFFFFF? No, PC+8 + imm24*4 -> next insn is PC+4 => imm24 = -1 = 0xFFFFFF!)
        0x5AFF_FFFF, 0x6AFF_FFFF, 0x7AFF_FFFF,
        // RSB (0x3), SBC (0x6), RSC (0x7), TEQ (0x9)
        0xE062_4000, 0xE0C2_4000, 0xE0E2_4000, 0xE132_0000,
        // MULS, MLA, UMULL, SMULL, UMLALS (A=1,S=1: 0xE0B5_4290), SMLALS (0xE0F5_4290)
        0xE014_0290, 0xE024_1290, 0xE085_4290, 0xE0C5_4290, 0xE0B5_4290, 0xE0F5_4290,
        // LDMIB (P=1,U=1: 0xE99D_0010), LDMDA (P=0,U=0: 0xE81D_0010) on SP (first sub sp, #16; add sp, #8)
        0xE24D_D010, 0xE28D_7008, 0xE997_0010, 0xE817_0010, 0xE28D_D010,
        // Single data transfer pre-index writeback (U=0,W=1): STR r0, [sp, #-8]!; LDR r4, [sp], #8
        0xE52D_0008, 0xE49D_4008,
        // Halfword pre-index writeback (W=1): STRH r0, [sp, #-8]!; LDRH r4, [sp, #0]; LDRSH; LDRSB; ADD sp, sp, #8
        0xE16D_00B8, 0xE15D_40B0, 0xE15D_40F0, 0xE15D_40D0, 0xE28D_D008,
        // ARMv4 MOV PC, R4 (820!) & PUSH {LR}; POP {PC} (1025 false!)
        0xE28F_4000, 0xE1A0_F004, // adr r4, .+8; mov pc, r4!
        0xE3A0_0000, // mov r0, #0
        0xE92D_4000, 0xE8BD_8000, // push {lr}; pop {pc} -> 1025!
    ];
    let mut v4_bytes = Vec::with_capacity(armv4_insns.len() * 4);
    for &w in armv4_insns {
        v4_bytes.extend_from_slice(&w.to_le_bytes());
    }
    let pe_v4 = build_synth_pe(0x01C0, false, 0x1000, &v4_bytes, &[]);
    let mut vm_v4 = Arm32Vm::from_pe_bytes(&pe_v4, "", &[("CE", "1")], Rc::clone(&sh))?;
    assert_eq!(vm_v4.run_with_coverage(1000, false)?.exit_code, 0);

    // ARMv4 with odd entry_rva=0x1001 -> strict ARMv4 entered Thumb state illegally (643-647)!
    let pe_v4_odd = build_synth_pe(0x01C0, false, 0x1001, &[0x00, 0x20, 0x70, 0x47], &[]);
    assert!(Arm32Vm::from_pe_bytes(&pe_v4_odd, "", &[], Rc::clone(&sh))?.run(16).is_err());

    // ARMv4 CreateThread (tid_ptr=0 -> 726 & !is_thumb2 -> 731!)
    let v4_main: &[u32] = &[
        0xE92D_4010, // 0: push {r4, lr}
        0xE24D_D008, // 1: sub sp, sp, #8
        0xE3A0_0000, // 2: mov r0, #0
        0xE58D_0000, // 3: str r0, [sp, #0]
        0xE58D_0004, // 4: str r0, [sp, #4] (tid_ptr = 0 -> 726!)
        0xE28F_2000, // 5: adr r2, thread_proc (patched below!)
        0xE3A0_1000, // 6: mov r1, #0
        0xE3A0_3000, // 7: mov r3, #0
        0xE59F_C000, // 8: ldr r12, [pc, #...] -> IAT[0] ptr (patched below!)
        0xE59C_4000, // 9: ldr r4, [r12]
        0xE1A0_E00F, // 10: mov lr, pc
        0xE1A0_F004, // 11: mov pc, r4
        0xE28D_D008, // 12: add sp, #8
        0xE3A0_0000, // 13: mov r0, #0
        0xE8BD_8010, // 14: pop {r4, pc}
    ];
    let tp_off = u32::try_from(v4_main.len() * 4).unwrap_or(0) - (5 * 4 + 8);
    let iat_lit_off = u32::try_from((v4_main.len() + 2) * 4).unwrap_or(0) - (8 * 4 + 8);
    let mut v4_ct_b = Vec::new();
    for (idx, &w) in v4_main.iter().enumerate() {
        let fw = match idx {
            5 => 0xE28F_2000 | tp_off,
            8 => 0xE59F_C000 | iat_lit_off,
            _ => w,
        };
        v4_ct_b.extend_from_slice(&fw.to_le_bytes());
    }
    v4_ct_b.extend_from_slice(&0xE3A0_0000_u32.to_le_bytes()); // thread_proc: mov r0, #0
    v4_ct_b.extend_from_slice(&0xE12F_FF1E_u32.to_le_bytes()); // bx lr
    v4_ct_b.extend_from_slice(&0x0040_2100_u32.to_le_bytes()); // &IAT[0]
    let pe_v4_ct = build_synth_pe(0x01C0, false, 0x1000, &v4_ct_b, &["CreateThread"]);
    assert_eq!(Arm32Vm::from_pe_bytes(&pe_v4_ct, "", &[], Rc::clone(&sh))?.run(200)?.exit_code, 0);

    // ARMv4 traps: unaligned LDR, undefined 0xE7F0_00F0, illegal BX to Thumb (`mov r0, #1; bx r0`), bad halfword (`sh_op=0`: 0xE11D_0090), unhandled coproc (`0xEE00_0000`)
    for bad_seq in [
        &[0xE59D_0001_u32][..],
        &[0xE7F0_00F0][..],
        &[0xE3A0_0001, 0xE12F_FF10][..],
        &[0xE11D_0090][..],
        &[0xEE00_0000][..],
    ] {
        let mut b = Vec::new();
        for &w in bad_seq {
            b.extend_from_slice(&w.to_le_bytes());
        }
        let pe_bad = build_synth_pe(0x01C0, false, 0x1000, &b, &[]);
        let mut bvm = Arm32Vm::from_pe_bytes(&pe_bad, "", &[], Rc::clone(&sh))?;
        assert!(bvm.run(16).is_err());
    }
    Ok(())
}

#[test]
fn arm32_thumb2_opcode_matrix() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));

    // Thumb-2 (0x01C4) starting in ARM mode at even RVA 0x1000: first BX R0 to ARM .+8 (1025!), then POP {PC} to Thumb!
    let arm_to_thumb: &[u32] = &[
        0xE28F_0000, // adr r0, 0x1008 (ARM)
        0xE12F_FF10, // bx r0 -> 1025!
        0xE28F_0005, // 0x1008: add r0, pc, #5 (points to 0x1014 | 1)
        0xE52D_0004, // push {r0}
        0xE8BD_8000, // pop {pc} -> switches to Thumb at 0x1014!
        0x4770_2000, // 0x1014: movs r0, #0; bx lr
    ];
    let mut a2t = Vec::new();
    for &w in arm_to_thumb {
        a2t.extend_from_slice(&w.to_le_bytes());
    }
    let pe_a2t = build_synth_pe(0x01C4, false, 0x1000, &a2t, &[]);
    assert_eq!(Arm32Vm::from_pe_bytes(&pe_a2t, "", &[], Rc::clone(&sh))?.run(64)?.exit_code, 0);

    // Thumb-2 comprehensive Thumb16 + Thumb32 instruction matrix
    let thumb_hws: &[u16] = &[
        0x200A, 0x2102, 0x2200, // movs r0, #10; movs r1, #2; movs r2, #0
        // Outside IT (`set_f == true`) LSLS imm5, ADDS imm8, SUBS imm8 -> 1359, 1385, 1392!
        0x0043, 0x3001, 0x3801,
        // Inside IT (`set_f == false`) across lsl imm5, add/sub imm8, eor, lsl, adc, sbc, neg, mul, bic, mvn + NOP 0xBF00:
        0x2A00, 0xBF01, 0x0043, 0x3001, 0x3801, 0x404B, // cmp r2,#0; itttt eq; lsl r3,r0,#1; add r0,#1; sub r0,#1; eor
        0x2A00, 0xBF02, 0x408B, 0x414B, 0x418B, // ittt eq; lsl; adc; sbc
        0x2A00, 0xBF01, 0x424B, 0x434B, 0x438B, 0x43CB, // itttt eq; neg; mul; bic; mvn
        0xBF00, // nop outside IT!
        // Thumb16 ALU: adds/subs imm3, ands, eors, lsls, lsrs, asrs, adcs, sbcs, rors, cmn, orrs, muls, bics, mvns, rsbs(negs)
        0x1C43, 0x1E43, 0x400B, 0x404B, 0x408B, 0x40CB, 0x410B, 0x414B,
        0x418B, 0x41CB, 0x42CB, 0x430B, 0x434B, 0x438B, 0x43CB, 0x424B,
        // Thumb16 LDR literal [pc, #0], ADD R3, PC (0x447B -> read_reg(15) in Thumb!), ADR r3, .+4, SXTH/SXTB/UXTH/UXTB, CBNZ r1, .+4
        0x4B00, 0x447B, 0xA300, 0xB203, 0xB243, 0xB283, 0xB2C3, 0xB901, 0xBF00,
        // Stack scratch for Thumb16 reg-offset LDRSB/LDRH/LDRSH + STMIA/LDMIA (including rn in list -> 1771!)
        0xB084, // sub sp, #16
        0x466C, // mov r4, sp
        0x56A3, 0x5AA3, 0x5EA3, // ldrsb/ldrh/ldrsh r3, [r4, r2]
        0xC403, 0x466C, 0xCC03, // stmia r4!, {r0, r1}; mov r4, sp; ldmia r4!, {r0, r1}
        0x466C, 0xCC10, // mov r4, sp; ldmia r4!, {r4} (rn in list -> 1771!)
        // Thumb32: thumb_expand_imm_c modes 1/2/3 + ORRS/ORNS/BICS/ADCS/SBCS/RSBS + EOR.W(s=0) + TEQ.W + ADC.W(s=0) + PLD [sp] (2015) + B.W .+4 & B.EQ.W .+4 (1995)
        0xF050, 0x1301, 0xF070, 0x2301, 0xF030, 0x3301,
        0xF150, 0x0301, 0xF170, 0x0301, 0xF1D0, 0x0301,
        0xF080, 0x0301, 0xF090, 0x0F01, 0xF140, 0x0301, 0xF160, 0x0301, // eor.w, teq.w, adc.w(s=0), sbc.w(s=0 -> 2276!)
        0xF3BF, 0x8F4F, // dsb sy -> 1949!
        0xF81D, 0xF000, // pld [sp] -> 2015!
        0xF000, 0xB800, // b.w .+4 (is_bl=false -> 1995!)
        0xF000, 0x8000, // b.eq.w .+4
        // ADR.W, SUBW pc, SUBW rn, LSLS.W reg, SXTH.W/UXTH.W/SXTB.W/UXTB.W, CLZ
        0xF20F, 0x0304, 0xF2AF, 0x0304, 0xF2A1, 0x0301,
        0xFA11, 0xF301,
        0xFA0F, 0xF381, 0xFA1F, 0xF381, 0xFA4F, 0xF381, 0xFA5F, 0xF381,
        0xFAB1, 0xF381,
        // SDIV/UDIV (normal & div0), SMULL, UMULL, MLA, MLS
        0xFB90, 0xF3F1, 0xFB90, 0xF3F2, 0xFBB0, 0xF3F1, 0xFBB0, 0xF3F2,
        0xFB80, 0x3401, 0xFBA0, 0x3401, 0xFB00, 0x1301, 0xFB00, 0x1311,
        // Thumb32 LDR literal (+4 & -4), pre/post-idx LDR.W/LDRSB.W/LDRSH.W, LDMIB.W/LDMDA.W
        0xF8DF, 0x3004, 0xF85F, 0x3004,
        0xF85D, 0x3F04, 0xF85D, 0x3B04,
        0xF91D, 0x3C00, 0xF93D, 0x3C00,
        0xF10D, 0x0404, 0xE994, 0x0008, 0xE814, 0x0008,
        0xB004, // add sp, #16
        0x2000, 0x4770, // movs r0, #0; bx lr
    ];
    let mut th_bytes = Vec::with_capacity(thumb_hws.len() * 2);
    for &hw in thumb_hws {
        th_bytes.extend_from_slice(&hw.to_le_bytes());
    }
    let pe_v7 = build_synth_pe(0x01C4, false, 0x1001, &th_bytes, &[]);
    let mut vm_v7 = Arm32Vm::from_pe_bytes(&pe_v7, "WINCMD_ARM32.EXE /C VER", &[], Rc::clone(&sh))?;
    assert_eq!(vm_v7.run(1000)?.exit_code, 0);
    Ok(())
}

#[test]
fn arm32_thumb2_pop_pc_thunks_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));

    // POP.W {R4, PC} (1858-1860), LDR.W PC, [SP], #4 (2077-2079), and GetProcAddress duplicate thunk cache (750!)
    let pop_pc_hws: &[u16] = &[
        0xE92D, 0x4010, // 0x1000: push.w {r4, lr}
        0xF000, 0xF80A, // 0x1004: bl 0x101C (subroutine ending in `ldr.w pc, [sp], #4`!)
        0xF8DF, 0xC01C, // 0x1008: ldr.w r12, [pc, #0x1C] -> [0x1028] = 0x00402100 (IAT)
        0x2000, 0xF8DF, 0x1018, 0xF8DC, 0x4004, 0x47A0, // 0x100C..0x1018: r0=0, r1=[0x102C]("GetVersion"), blx IAT[1]
        0x2000, 0xF8DF, 0x100C, 0xF8DC, 0x4004, 0x47A0, // 0x1018..0x1024: 2nd GetProcAddress -> cache hit 750!
        0x2000, 0xE8BD, 0x8010, // movs r0, #0; pop.w {r4, pc} (1858-1860!)
    ];
    // Wait: let's place subroutine at 0x1030 (`B500` push {lr}; `F85D FB04` ldr.w pc, [sp], #4 -> 2077-2079!) and literals at 0x1028 & 0x102C:
    // Count bytes of pop_pc_hws WITHOUT the `bl` first:
    // 4 + 4 + 12 + 12 + 6 = 38 bytes = 0x26 -> pad to 0x28: [0x1028]=0x00402100, [0x102C]=0x00401038, [0x1030]=subroutine, [0x1038]="GetVersion\0"!
    // Let's compute exact PC-relative offsets:
    // 0x1000: E92D 4010 (4B)
    // 0x1004: F000 F814 -> PC+4=0x1008, +0x28 = 0x1030! (imm11 = 0x28/2 = 0x14 -> F000 F814!) (4B)
    // 0x1008: F8DF C01C -> base=(0x100C&!3)=0x100C, +0x1C = 0x1028! (4B)
    // 0x100C: 2000 (2B); 0x100E: F8DF 101C -> base=(0x1012&!3)=0x1010, +0x1C = 0x102C! (4B); 0x1012: F8DC 4004 (4B); 0x1016: 47A0 (2B)
    // 0x1018: 2000 (2B); 0x101A: F8DF 1010 -> base=(0x101E&!3)=0x101C, +0x10 = 0x102C! (4B); 0x101E: F8DC 4004 (4B); 0x1022: 47A0 (2B)
    // 0x1024: 2000 (2B); 0x1026: BD10 (pop {r4, pc}? No, we pushed {r4, lr} = 2 words, so `E8BD 8010` at 0x1026..0x102A -> shift literals +4 to 0x102C & 0x1030, sub at 0x1034, str at 0x103C!)
    let _ = pop_pc_hws;
    let exact_hws: &[u16] = &[
        0xE92D, 0x4010, // 0x1000: push.w {r4, lr}
        0xF000, 0xF816, // 0x1004: bl 0x1034 (PC+4=0x1008 + 0x2C = 0x1034)
        0xF8DF, 0xC020, // 0x1008: ldr.w r12, [0x100C + 0x20 = 0x102C]
        0x2000, 0xF8DF, 0x1020, 0xF8DC, 0x4004, 0x47A0, // r1 = [0x1010 + 0x20 = 0x1030]
        0x2000, 0xF8DF, 0x1014, 0xF8DC, 0x4004, 0x47A0, // r1 = [0x101C + 0x14 = 0x1030]
        0x2000, 0xE8BD, 0x8010, // 0x1024..0x102A: movs r0, #0; pop.w {r4, pc} (1858-1860!)
        0xBF00, // 0x102A: pad to 0x102C
    ];
    let mut pp_bytes = Vec::new();
    for &hw in exact_hws {
        pp_bytes.extend_from_slice(&hw.to_le_bytes());
    }
    pp_bytes.extend_from_slice(&0x0040_2100_u32.to_le_bytes()); // 0x102C: IAT base
    pp_bytes.extend_from_slice(&0x0040_103C_u32.to_le_bytes()); // 0x1030: &"GetVersion\0"
    pp_bytes.extend_from_slice(&0xB500_u16.to_le_bytes()); // 0x1034: push {lr}
    pp_bytes.extend_from_slice(&0xF85D_u16.to_le_bytes()); // 0x1036: ldr.w pc, [sp], #4 -> 2077-2079!
    pp_bytes.extend_from_slice(&0xFB04_u16.to_le_bytes());
    pp_bytes.resize(0x3C, 0);
    pp_bytes.extend_from_slice(b"GetVersion\0"); // 0x103C!
    let pe_pp = build_synth_pe(0x01C4, false, 0x1001, &pp_bytes, &["CreateThread", "GetProcAddress"]);
    assert_eq!(Arm32Vm::from_pe_bytes(&pe_pp, "", &[], Rc::clone(&sh))?.run(200)?.exit_code, 0);
    // Also test Thumb16 POP {PC} (1728-1732) in a 3-instruction snippet: `push {lr}; movs r0, #0; pop {pc}`!
    let t16_pop = build_synth_pe(0x01C4, false, 0x1001, &[0x00, 0xB5, 0x00, 0x20, 0x00, 0xBD], &[]);
    assert_eq!(Arm32Vm::from_pe_bytes(&t16_pop, "", &[], Rc::clone(&sh))?.run(32)?.exit_code, 0);

    // Misaligned SP at ARM32 IAT call (`sub sp, #4; ldr r0, =0x00402100; ldr r0, [r0]; bx r0` -> 687-694!)
    // + jump to unknown ARM32 thunk `0xF000_0FF0` (`movw r0, #0x0FF1; movt r0, #0xF000; bx r0` -> 697-701!)
    let sp_iat = build_synth_pe(
        0x01C4,
        false,
        0x1001,
        &[0x81, 0xB0, 0x42, 0xF2, 0x00, 0x10, 0xC0, 0xF2, 0x40, 0x00, 0x00, 0x68, 0x00, 0x47],
        &["GetVersion"],
    );
    assert!(Arm32Vm::from_pe_bytes(&sp_iat, "", &[], Rc::clone(&sh))?.run(16).is_err());
    let unk_th = build_synth_pe(
        0x01C4,
        false,
        0x1001,
        &[0x40, 0xF6, 0xF1, 0x70, 0xC7, 0xF6, 0x00, 0x70, 0x00, 0x47], // movw r0, #0x0FF1; movt r0, #0x7F00; bx r0 -> 697-701!
        &[],
    );
    assert!(Arm32Vm::from_pe_bytes(&unk_th, "", &[], Rc::clone(&sh))?.run(16).is_err());

    // Thumb-2 trap paths: misaligned SP at BLX & BL, BKPT (`0xBE00`), Thumb32 coproc (`0xEE00_0000` -> 1896),
    // plain imm sub_op (`0xF220_0000` -> 1947), `b_op=4` (`0xF000_C000` -> 1999), bad load/store (`0xF87D_0000`),
    // bad mul (`0xFB10_0000` -> 2161), bad long-mul (`0xFB90_0000` -> 2199), `0xFC00_0000` (2203), bad DP (`0xEAA0_0000`), bad misc (`0xFA90_F3A0`)
    for bad_th in [
        &[0x81_u8, 0xB0, 0x80, 0x47][..],
        &[0x81, 0xB0, 0x00, 0xF0, 0x00, 0xF8][..],
        &[0x00, 0xBE][..],
        &[0x00, 0xEE, 0x00, 0x00][..],
        &[0x20, 0xF2, 0x00, 0x00][..],
        &[0x00, 0xF0, 0x00, 0xC0][..],
        &[0x7D, 0xF8, 0x00, 0x00][..],
        &[0x10, 0xFB, 0x00, 0x00][..],
        &[0x90, 0xFB, 0x00, 0x00][..],
        &[0x00, 0xFC, 0x00, 0x00][..],
        &[0xA0, 0xEA, 0x00, 0x00][..],
        &[0x90, 0xFA, 0xA0, 0xF3][..],
        &[0xFE, 0xE7][..], // Thumb16 `b .` -> step limit 670-674!
    ] {
        let pe_bt = build_synth_pe(0x01C4, false, 0x1001, bad_th, &[]);
        let mut bvm = Arm32Vm::from_pe_bytes(&pe_bt, "/C VER", &[], Rc::clone(&sh))?;
        assert!(bvm.run(16).is_err());
    }
    let bog_a32 = build_synth_pe(
        0x01C4,
        false,
        0x1001,
        &[0x42, 0xF2, 0x00, 0x10, 0xC0, 0xF2, 0x40, 0x00, 0x00, 0x68, 0x00, 0x47],
        &["BogusArm32Api"],
    );
    assert!(Arm32Vm::from_pe_bytes(&bog_a32, "", &[], Rc::clone(&sh))?.run(16).is_err());
    Ok(())
}

#[test]
fn arm64_opcode_matrix_threads_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));
    // AArch64 matrix: ADR/ADRP, ADD/ADDS/SUB/SUBS (32/64, sh<<12), AND/ORR/EOR/ANDS bitmask (32/64, rotated),
    // MOVN/MOVZ/MOVK (32/64), SBFM/BFM/UBFM (imm_s >= rot_r & imm_s < rot_r), CBZ/CBNZ/TBZ/TBNZ/B.cond,
    // PAC/BTI hints, ORN/BIC/BICS shifted reg (LSL/LSR/ASR/ROR, 32/64), ADD/SUB extended reg (UXTB..SXTW),
    // CSEL/CSINC/CSINV/CSNEG, UDIV/SDIV (0 & non-0, 32/64), LSLV/LSRV/ASRV/RORV, MADD/MSUB (32/64),
    // LDARB/LDARH/LDAR/STLRB/STLRH/STLR, LDR literal (32/64/SW), STP/LDP (32/64, pre/post/off),
    // LDR/STR/LDRSB/LDRSH/LDRSW (imm, reg-offset, post-idx, pre-idx), CreateThread + GetProcAddress!
    let a64_insns: &[u32] = &[
        0xD503_233F, 0xD503_245F, // paciasp; bti c
        0x1000_0000, 0x9000_0001, // adr x0, #0; adrp x1, #0
        0x5280_0140, 0x72A0_0020, 0x1280_0002, // movz w0, #10; movk w0, #1, lsl #16; movn w2, #0
        0xD280_0143, 0xF2A0_0023, 0x9280_0004, // movz x3, #10; movk x3, #1, lsl #16; movn x4, #0
        0x1140_0400, 0x3100_0400, 0x5100_0400, 0x7100_0400, // add w0, lsl#12; adds; sub; subs
        0x9140_0463, 0xB100_0463, 0xD100_0463, 0xF100_0463, // 64-bit add/adds/sub/subs
        0x1200_0400, 0x3204_0400, 0x5200_0400, 0x7200_0400, // 32-bit and/orr(rot)/eor/ands
        0x9240_0463, 0xB244_0463, 0xD240_0463, 0xF240_0463, // 64-bit and/orr(rot)/eor/ands
        // Bitfield: SBFM, BFM, UBFM (imm_s >= rot_r, len=64, and imm_s < rot_r with sign-extend on x4=-1!)
        0x1302_1C00, 0x3302_1C00, 0x5302_1C00, // imm_s(7) >= rot_r(2)
        0x9340_FC80, // sbfm x0, x4, #0, #63 -> len == 64!
        0x937C_0C80, 0xB37C_0C63, 0xD37C_0C63, // x4=-1: sbfm sign-extend top bits + bfm + ubfm!
        // Shifted reg (LSL=0, LSR=1, ASR=2, ROR=3 + invert ORN/BIC + flags BICS, 32 & 64)
        0x0A20_0800, 0x2A60_0800, 0x4AA0_0800, 0x6AE0_0800,
        0x8A23_0863, 0xAA63_0863, 0xCAA3_0863, 0xEAE3_0863,
        0x0B00_0800, 0x2B40_0800, 0x4B80_0800, 0x6B00_0800,
        0x8B03_0863, 0xAB43_0863, 0xCB83_0863, 0xEB03_0863,
        // Extended reg (options 0,1,2,4,5,6,7 across 32 & 64, add/sub/adds/subs)
        0x0B20_0000, 0x2B20_2000, 0x4B20_4000, 0x6B20_8000,
        0x8B23_A063, 0xAB23_C063, 0xCB23_E063, 0xEB23_4063,
        // CSEL / CSINC / CSINV / CSNEG (cond true & false, 32 & 64)
        0x1A81_0000, 0x1A81_1000, 0x1A81_0400, 0x1A81_1400, 0x5A81_0000, 0x5A81_1400,
        0x9A84_0063, 0x9A84_0463, 0x9A84_1463, 0xDA84_0063, 0xDA84_1463,
        // UDIV / SDIV (by non-zero & zero) + LSLV / LSRV / ASRV / RORV (32 & 64)
        0x5280_0005, 0x5280_0046, // w5 = 0, w6 = 2
        0x1AC6_0800, 0x1AC5_0800, 0x1AC6_0C00, 0x1AC5_0C00,
        0x1AC6_2000, 0x1AC6_2400, 0x1AC6_2800, 0x1AC6_2C00,
        0x9AC6_0863, 0x9AC5_0863, 0x9AC6_0C63, 0x9AC5_0C63,
        0x9AC6_2063, 0x9AC6_2463, 0x9AC6_2863, 0x9AC6_2C63,
        // MADD / MSUB (32 & 64)
        0x1B06_0400, 0x1B06_8400, 0x9B06_0463, 0x9B06_8463,
        // Branches with off=4 (next insn): CBZ/CBNZ (32/64), TBZ/TBNZ, B.EQ/B.NE/B.MI/B.VS/B.AL
        0x3400_0025, 0x3500_0026, 0xB400_0025, 0xB500_0026,
        0x3600_0025, 0x3700_0026, 0x5400_0020, 0x5400_0021, 0x5400_0024, 0x5400_0026, 0x5400_002E,
        // Stack memory ops: 32-bit STP/LDP pre/post, STLRB/H/W/X + LDARB/H/W/X, LDR literal (32/64/SW),
        // LDRSB/LDRSH/LDRSW (32 & 64) + reg-offset + unscaled pre/post
        0x29BE_1BE6, 0x28C2_1BE6, // stp w6, w6, [sp, #-16]!; ldp w6, w6, [sp], #16
        0xD100_43FF, // sub sp, sp, #16
        0x089F_FC06, 0x489F_FC06, 0x889F_FC06, 0xC89F_FC06, // stlrb/h/w/x [sp] (rn=31 -> encode rn=31: | 0x3E0!)
        0xD503_201F, // nop
        0x9100_43FF, // add sp, sp, #16
        0x5280_0000, 0xD65F_03C0, // mov w0, #0; ret
    ];
    let mem_insns: &[u32] = &[
        0xD100_43FF, // sub sp, sp, #16
        0x08DF_FFE0, 0x48DF_FFE0, 0x88DF_FFE0, 0xC8DF_FFE0, // ldarb/h/w/x x0, [sp]
        0x1800_0000, 0x5800_0000, 0x9800_0000, // ldr w0/x0/ldrsw x0, .+0
        0x3980_03E0, 0x39C0_03E0, 0x7980_03E0, 0x79C0_03E0, 0xB980_03E0, // ldrsb/sh/sw (x0/w0) [sp]
        0x5280_0001, // mov w1, #0
        0xF821_6BE0, 0xF861_6BE0, // str/ldr x0, [sp, x1] (reg-offset!)
        0xF800_0FE0, 0xF840_07E0, 0xF840_03E0, // str pre-idx, ldr post-idx, ldur [sp, #0] (mode=0!)
        0x9100_43FF, // add sp, sp, #16
        0x5280_0000, 0xD65F_03C0,
    ];
    for list in [a64_insns, mem_insns] {
        let mut b = Vec::with_capacity(list.len() * 4);
        for &w in list {
            let fixed = if (w & 0x3F00_0000) == 0x0800_0000 && ((w >> 22) & 1) == 0 { w | 0x03E6 } else { w };
            b.extend_from_slice(&fixed.to_le_bytes());
        }
        let pe = build_synth_pe(0xAA64, true, 0x1000, &b, &[]);
        let mut vm = Arm64Vm::from_pe_bytes(&pe, r#""C:\WINCMD_ARM64.EXE" /C VER"#, &[("K", "V")], Rc::clone(&sh))?;
        assert_eq!(vm.run_with_coverage(1000, false)?.exit_code, 0);
    }
    Ok(())
}

#[test]
fn arm64_threads_thunks_and_traps() -> Result<(), ToolError> {
    let sh = Rc::new(RefCell::new(SharedWinEnv::new(false)));

    // CreateThread (both tid_ptr != 0 and tid_ptr == 0!) + GetProcAddress duplicate thunk reuse on Arm64Vm
    let mut ct_insns: Vec<u32> = vec![
        0xA9BF_7BFD, // stp x29, x30, [sp, #-16]!
        0x1000_0282, // adr x2, 0x1054 (thread proc)
        0x9100_03E5, // mov x5, sp (tid_ptr != 0)
        0xB000_0010, // adrp x16, +0x1000 (0x1_4000_2000)
        0xF940_8210, // ldr x16, [x16, #0x100] (IAT[0] = CreateThread)
        0xD63F_0200, // blr x16
        0x1000_0202, // adr x2, 0x1054
        0xD280_0005, // mov x5, #0 (tid_ptr == 0!)
        0xB000_0010, 0xF940_8210, 0xD63F_0200, // CreateThread again with tid_ptr=0!
        // Call GetProcAddress (IAT[1] at +0x108) twice for "GetVersion\0" at 0x105C!
        0xB000_0010, 0xF940_8610, // ldr x16, [x16, #0x108]
        0x1000_0141, 0xD63F_0200, // adr x1, 0x105C (+0x28); blr x16 (1st GetProcAddress -> fresh thunk)
        0xB000_0010, 0xF940_8610,
        0x1000_00C1, 0xD63F_0200, // adr x1, 0x105C (+0x18); blr x16 (2nd -> hits existing thunk cache!)
        0xA8C1_7BFD, // ldp x29, x30, [sp], #16
        0x5280_0000, // mov w0, #0
        0xD65F_03C0, // ret
    ];
    while ct_insns.len() < 21 {
        ct_insns.push(0xD503_201F);
    }
    ct_insns.extend_from_slice(&[0x5280_0000, 0xD65F_03C0]); // 0x1054: thread proc `mov w0, #0; ret`
    let mut ct_bytes = Vec::new();
    for w in ct_insns {
        ct_bytes.extend_from_slice(&w.to_le_bytes());
    }
    ct_bytes.extend_from_slice(b"GetVersion\0"); // 0x105C!
    let pe_ct = build_synth_pe(0xAA64, true, 0x1000, &ct_bytes, &["CreateThread", "GetProcAddress"]);
    let mut vm_ct = Arm64Vm::from_pe_bytes(&pe_ct, "", &[], Rc::clone(&sh))?;
    assert_eq!(vm_ct.run(1000)?.exit_code, 0);

    // SP misaligned at ARM64 IAT thunk call + unhandled ARM64 IAT import
    let sp_bad_call: &[u32] = &[0xD100_23FF, 0xB000_0010, 0xF940_8210, 0xD63F_0200]; // sub sp, #8; blr IAT[0]
    let mut spb = Vec::new();
    for &w in sp_bad_call {
        spb.extend_from_slice(&w.to_le_bytes());
    }
    assert!(Arm64Vm::from_pe_bytes(&build_synth_pe(0xAA64, true, 0x1000, &spb, &["GetVersion"]), "", &[], Rc::clone(&sh))?.run(16).is_err());
    let bog_call: &[u32] = &[0xB000_0010, 0xF940_8210, 0xD63F_0200];
    let mut bogb = Vec::new();
    for &w in bog_call {
        bogb.extend_from_slice(&w.to_le_bytes());
    }
    assert!(Arm64Vm::from_pe_bytes(&build_synth_pe(0xAA64, true, 0x1000, &bogb, &["BogusArm64Api"]), "", &[], Rc::clone(&sh))?.run(16).is_err());

    // Trap paths on Arm64Vm: unaligned PC, unmapped fetch, unknown thunk (0x0000_7FF7_F000_FFF0), X18 write, SP alignment fault, bad bitmasks, bad MOV wide, SIMD STP, unhandled opcodes, step limit
    for bad_seq in [
        &[0xD280_0020_u32, 0xD61F_0000][..], // movz x0, #1; br x0 -> unaligned PC!
        &[0xD2A0_0020, 0xD61F_0000][..], // movz x0, #0x10000; br x0 -> unmapped fetch!
        &[0xD29F_FE00, 0xF2BE_0000, 0xF2CF_FEE0, 0xD61F_0000][..], // x0 = 0x0000_7FF7_F000_FFF0; br x0 -> unknown thunk!
        &[0xD280_0032][..], // movz x18, #1 -> X18 violation!
        &[0xD100_23FF, 0xF940_03E0][..], // sub sp, sp, #8; ldr x0, [sp] -> SP alignment fault!
        &[0x1200_FC00][..], // invalid bitmask imm (combined == 0)
        &[0x1200_F800][..], // invalid bitmask imm (highest == 0)
        &[0x9240_FC00][..], // invalid bitmask imm (s == levels)
        &[0x3280_0000][..], // invalid MOV wide opc=1
        &[0x2D00_03E0][..], // SIMD STP v_fp=1
        &[0x0000_0000][..], // unhandled top-level op0=0
        &[0x1380_0000][..], // unhandled DP-imm -> 866-872!
        &[0x1080_0000][..], // unhandled DP-imm
        &[0xD420_0000][..], // BRK -> unhandled branch/sys
        &[0x1AC1_0000][..], // unhandled DP-2src32 opcode=0
        &[0x9AC1_0000][..], // unhandled DP-2src64 opcode=0
        &[0x1B40_0000][..], // unhandled DP-3src op31=2
        &[0x1A20_0000][..], // unhandled DP-reg outside 0x1B00_0000 -> hits 1254!
        &[0x0C00_0000][..], // unhandled load/store
        &[0x1400_0000][..], // `b .` infinite loop -> step timeout!
    ] {
        let mut b = Vec::new();
        for &w in bad_seq {
            b.extend_from_slice(&w.to_le_bytes());
        }
        let pe = build_synth_pe(0xAA64, true, 0x1000, &b, &[]);
        let mut vm = Arm64Vm::from_pe_bytes(&pe, "", &[], Rc::clone(&sh))?;
        assert!(vm.run(16).is_err());
    }
    Ok(())
}
