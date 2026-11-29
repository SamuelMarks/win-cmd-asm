//! Comprehensive coverage tests for `win16_ne.rs` (`NE` Protected-Mode loader, relocations,
//! LDT `#GP` traps, `WndProc` callbacks, and `KERNEL`/`USER`/`GDI`/`SHELL`/`WFWNET`/`TOOLHELP` APIs).

use emu_cov::win16_ne::{Win16Era, Win16State};
use emu_cov::{DosEra, DosVm};
use wincmd_diag::ToolError;

/// Builds a synthetic 2-segment `MZ`+`NE` binary (`seg 1 = code` at `0x1007`, `seg 2 = data` at `0x1017`).
fn build_synth_ne(
    code: &[u8],
    data: &[u8],
    mod_names: &[&str],
    code_relocs: &[[u8; 8]],
    init_ss_sp: (u16, u16),
    seg_overrides: Option<&[(u16, u16, u16, u16)]>,
) -> Vec<u8> {
    let mut img = vec![0_u8; 0x80];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());

    let ne_off = 0x80_usize;
    img.resize(ne_off + 0x40, 0);
    img[ne_off..ne_off + 2].copy_from_slice(b"NE");
    img[ne_off + 0x0E..ne_off + 0x10].copy_from_slice(&2_u16.to_le_bytes()); // autodata = seg 2
    img[ne_off + 0x10..ne_off + 0x12].copy_from_slice(&0x0400_u16.to_le_bytes()); // heap
    img[ne_off + 0x12..ne_off + 0x14].copy_from_slice(&0x0800_u16.to_le_bytes()); // stack
    img[ne_off + 0x14..ne_off + 0x16].copy_from_slice(&0_u16.to_le_bytes()); // entry IP = 0
    img[ne_off + 0x16..ne_off + 0x18].copy_from_slice(&1_u16.to_le_bytes()); // entry CS = seg 1
    img[ne_off + 0x18..ne_off + 0x1A].copy_from_slice(&init_ss_sp.1.to_le_bytes()); // init SP
    img[ne_off + 0x1A..ne_off + 0x1C].copy_from_slice(&init_ss_sp.0.to_le_bytes()); // init SS
    img[ne_off + 0x37] = 0x02; // 80286 instructions enabled

    // Segment table at ne_off + 0x40 (rel 0x40)
    let segtab_rel = u16::try_from(img.len() - ne_off).unwrap_or(0);
    img[ne_off + 0x22..ne_off + 0x24].copy_from_slice(&segtab_rel.to_le_bytes());
    let segs_count = seg_overrides.map_or(2_u16, |s| u16::try_from(s.len()).unwrap_or(2));
    img[ne_off + 0x1C..ne_off + 0x1E].copy_from_slice(&segs_count.to_le_bytes());
    let segtab_pos = img.len();
    img.resize(segtab_pos + usize::from(segs_count) * 8, 0);

    // Resource table with 1 RT_ICON type + terminator
    let rsrc_rel = u16::try_from(img.len() - ne_off).unwrap_or(0);
    img[ne_off + 0x24..ne_off + 0x26].copy_from_slice(&rsrc_rel.to_le_bytes());
    img.extend_from_slice(&0_u16.to_le_bytes()); // rscAlignShift
    img.extend_from_slice(&0x8003_u16.to_le_bytes()); // rtTypeID = RT_ICON
    img.extend_from_slice(&1_u16.to_le_bytes()); // rtResourceCount = 1
    img.extend_from_slice(&0_u32.to_le_bytes()); // reserved
    img.extend_from_slice(&[0_u8; 12]); // 1 TNAMEINFO
    img.extend_from_slice(&0_u16.to_le_bytes()); // end of resource types
    let restab_rel = u16::try_from(img.len() - ne_off).unwrap_or(0);
    img[ne_off + 0x26..ne_off + 0x28].copy_from_slice(&restab_rel.to_le_bytes());

    // Module reference table + Imported names table
    let modtab_rel = u16::try_from(img.len() - ne_off).unwrap_or(0);
    img[ne_off + 0x28..ne_off + 0x2A].copy_from_slice(&modtab_rel.to_le_bytes());
    img[ne_off + 0x1E..ne_off + 0x20]
        .copy_from_slice(&u16::try_from(mod_names.len()).unwrap_or(0).to_le_bytes());
    let modtab_pos = img.len();
    img.resize(modtab_pos + mod_names.len() * 2, 0);
    let imptab_rel = u16::try_from(img.len() - ne_off).unwrap_or(0);
    img[ne_off + 0x2A..ne_off + 0x2C].copy_from_slice(&imptab_rel.to_le_bytes());
    let imptab_start = img.len();
    img.push(0);
    for (i, m) in mod_names.iter().enumerate() {
        let rel = u16::try_from(img.len() - imptab_start).unwrap_or(0);
        img[modtab_pos + i * 2..modtab_pos + i * 2 + 2].copy_from_slice(&rel.to_le_bytes());
        img.push(u8::try_from(m.len()).unwrap_or(0));
        img.extend_from_slice(m.as_bytes());
    }

    // Align to 512-byte sector 2 (0x0400) for segment 1 (`align_shift = 0` -> defaults to 9!)
    img.resize(0x0400, 0);
    if let Some(ovs) = seg_overrides {
        for (i, &(sec, raw_l, flg, min_l)) in ovs.iter().enumerate() {
            let p = segtab_pos + i * 8;
            img[p..p + 2].copy_from_slice(&sec.to_le_bytes());
            img[p + 2..p + 4].copy_from_slice(&raw_l.to_le_bytes());
            img[p + 4..p + 6].copy_from_slice(&flg.to_le_bytes());
            img[p + 6..p + 8].copy_from_slice(&min_l.to_le_bytes());
        }
        img.extend_from_slice(code);
        return img;
    }

    let c_len = u16::try_from(code.len().max(1)).unwrap_or(1);
    let c_flags: u16 = if code_relocs.is_empty() { 0x0000 } else { 0x0100 };
    img[segtab_pos..segtab_pos + 2].copy_from_slice(&2_u16.to_le_bytes()); // sec_off = 2 (0x0400)
    img[segtab_pos + 2..segtab_pos + 4].copy_from_slice(&c_len.to_le_bytes());
    img[segtab_pos + 4..segtab_pos + 6].copy_from_slice(&c_flags.to_le_bytes());
    img[segtab_pos + 6..segtab_pos + 8].copy_from_slice(&0x1000_u16.to_le_bytes());
    img.extend_from_slice(code);
    if code.is_empty() {
        img.push(0x90);
    }
    if !code_relocs.is_empty() {
        let nr = u16::try_from(code_relocs.len()).unwrap_or(0);
        img.extend_from_slice(&nr.to_le_bytes());
        for r in code_relocs {
            img.extend_from_slice(r);
        }
    }

    img.resize(0x1000, 0);
    let d_len = u16::try_from(data.len().max(16)).unwrap_or(16);
    img[segtab_pos + 8..segtab_pos + 10].copy_from_slice(&8_u16.to_le_bytes()); // sec_off = 8 (0x1000)
    img[segtab_pos + 10..segtab_pos + 12].copy_from_slice(&d_len.to_le_bytes());
    img[segtab_pos + 12..segtab_pos + 14].copy_from_slice(&0x0001_u16.to_le_bytes()); // DATA
    img[segtab_pos + 14..segtab_pos + 16].copy_from_slice(&0x2000_u16.to_le_bytes());
    img.extend_from_slice(data);
    img.resize(0x1000 + usize::from(d_len), 0);
    img
}

/// Appends `PUSH word` (for each arg in `args_top_last`, pushed left-to-right so last is at `[SP+4]`)
/// followed by `CALL FAR THUNK_CS_SEL:(0x0010 + api_idx * 4)`.
fn emit_win16_call(code: &mut Vec<u8>, api_idx: u16, words_pushed_in_order: &[u16]) {
    for &w in words_pushed_in_order {
        code.push(0x68);
        code.extend_from_slice(&w.to_le_bytes());
    }
    let ip = 0x0010 + api_idx * 4;
    code.push(0x9A);
    code.extend_from_slice(&ip.to_le_bytes());
    code.extend_from_slice(&Win16State::THUNK_CS_SEL.to_le_bytes());
}

#[test]
fn ne_loader_relocs_ldt_gp_faults_and_callback_errors() -> Result<(), ToolError> {
    let mut vm = DosVm::new(DosEra::Dos400);
    assert!(vm.load_ne(b"short", Win16Era::Win310, "").is_err());
    let mut bad_ne = vec![0_u8; 0x100];
    bad_ne[0..2].copy_from_slice(b"MZ");
    bad_ne[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    assert!(vm.load_ne(&bad_ne, Win16Era::Win310, "").is_err());

    // Segment overrides: sec_off=0 (bss), raw_u16=0 (64K), min_u16=0 (64K), init_ss=0 & init_sp=0, reloc_pos OOB
    let ovs = [
        (2_u16, 4_u16, 0x0100_u16, 0_u16), // reloc flag set, but image ends right after 4 bytes -> reloc_pos + 2 > len!
        (0_u16, 0_u16, 0x0001_u16, 0_u16), // sec_off=0, min_u16=0 -> 64K
        (2_u16, 0_u16, 0x0001_u16, 16_u16), // sec_off=2, raw_u16=0 -> 64K
    ];
    let img_ov = build_synth_ne(&[0xB8, 0x00, 0x4C, 0xCD], &[], &[], &[], (0, 0), Some(&ovs));
    vm.load_ne(&img_ov, Win16Era::Win310, "ARG")?;

    // Truncated relocation entry (n_relocs = 5, only 1 reloc present) + chained fixups + addr_type 2/3/5/99 + reloc_type 0/1/2
    // Code layout (32 bytes): chained word at +16 (-> +18 -> 0xFFFF)
    let mut c_rel = vec![0xB8_u8, 0x00, 0x4C, 0xCD, 0x21];
    c_rel.resize(32, 0);
    c_rel[16..18].copy_from_slice(&18_u16.to_le_bytes()); // chain 16 -> 18
    c_rel[18..20].copy_from_slice(&0xFFFF_u16.to_le_bytes());
    let relocs = [
        [2, 0, 16, 0, 1, 0, 0, 0], // addr_type=2, internal seg 1, chained 16->18!
        [2, 1, 20, 0, 1, 0, 114, 0], // KERNEL.114 (__AHINCR, val_sel=0) with addr_type=2!
        [3, 1, 22, 0, 1, 0, 95, 0], // KERNEL.95 (LoadLibrary), addr_type=3
        [5, 1, 26, 0, 1, 0, 107, 0], // KERNEL.107 (SetErrorMode), addr_type=5
        [99, 1, 28, 0, 2, 0, 107, 0], // USER.107 (DefWindowProc), addr_type=99
        [5, 1, 28, 0, 2, 0, 109, 0], // USER.109 (PeekMessage)
        [5, 1, 28, 0, 2, 0, 173, 0], // USER.173 (LoadCursor)
        [5, 1, 28, 0, 2, 0, 176, 0], // USER.176 (LoadIcon)
        [5, 1, 28, 0, 3, 0, 87, 0], // GDI.87 (GetStockObject)
        [5, 1, 28, 0, 3, 0, 91, 0], // GDI.91 (GetTextMetrics)
        [5, 2, 28, 0, 1, 0, 1, 0], // reloc_type=2 -> continue!
    ];
    let mut img_rel = build_synth_ne(&c_rel, &[], &["KERNEL", "USER", "GDI"], &relocs, (2, 0x1000), None);
    vm.load_ne(&img_rel, Win16Era::Win310, "")?;
    let _ = vm.run(16)?;

    // Truncated reloc record mid-table (patch n_relocs at 0x0400 + 32 to 99, truncate before data)
    img_rel[0x0420..0x0422].copy_from_slice(&99_u16.to_le_bytes());
    img_rel.truncate(0x0420 + 2 + 11 * 8 + 4);
    img_rel[0x80 + 0x1C..0x80 + 0x1E].copy_from_slice(&1_u16.to_le_bytes());
    vm.load_ne(&img_rel, Win16Era::Win310, "")?;

    // Unresolved ordinal imports in KERNEL, USER, GDI, and UNKNOWN module
    for (mod_idx, ord) in [(1_u8, 9999_u16), (2, 9999), (3, 9999), (4, 1)] {
        let bad_r = [[3, 1, 8, 0, mod_idx, 0, ord.to_le_bytes()[0], ord.to_le_bytes()[1]]];
        let bad_img = build_synth_ne(&[0_u8; 16], &[], &["KERNEL", "USER", "GDI", "BOGUS"], &bad_r, (2, 0x800), None);
        assert!(vm.load_ne(&bad_img, Win16Era::Win310, "").is_err());
    }

    // LDT #GP fault matrix:
    // 1) ES=0 allowed, then ES=0xDEAD -> #GP; 2) CS=0x1017 (data) -> #GP; 3) SS=0x1007 (code) -> #GP;
    // 4) unallocated sregs[ES]=0xDEAD read -> #GP; 5) offset > limit -> #GP; 6) write [cs:0] -> #GP
    for gp_code in [
        vec![0x31_u8, 0xC0, 0x8E, 0xC0, 0xB8, 0xAD, 0xDE, 0x8E, 0xC0], // ES=0 ok, then ES=0xDEAD
        vec![0xEA, 0x00, 0x00, 0x17, 0x10], // jmp far 0x1017:0 (non-exec data selector)
        vec![0xB8, 0x07, 0x10, 0x8E, 0xD0], // mov ss, 0x1007 (non-writable code selector)
        vec![0xBB, 0xFF, 0xFF, 0x8A, 0x07], // mov al, [ds:0xFFFF] (exceeds segment limit!)
        vec![0x2E, 0xC6, 0x06, 0x00, 0x00, 0x90], // mov byte [cs:0], 0x90 (code write!)
    ] {
        let gp_img = build_synth_ne(&gp_code, &[0_u8; 32], &[], &[], (2, 0x0400), None);
        vm.load_ne(&gp_img, Win16Era::Win310, "")?;
        assert!(vm.run(16).is_err());
    }
    let unalloc_img = build_synth_ne(&[0x26, 0x8A, 0x06, 0x00, 0x00], &[0_u8; 32], &[], &[], (2, 0x0400), None);
    vm.load_ne(&unalloc_img, Win16Era::Win310, "")?;
    vm.sregs[DosVm::ES] = 0xDEAD;
    assert!(vm.run(16).is_err());

    // Callback error paths: empty callback_stack jump to CALLBACK_RET_IP, and WndProc SP mismatch!
    let mut cb_empty = vec![0xEA_u8];
    cb_empty.extend_from_slice(&Win16State::CALLBACK_RET_IP.to_le_bytes());
    cb_empty.extend_from_slice(&Win16State::THUNK_CS_SEL.to_le_bytes());
    let cb_img1 = build_synth_ne(&cb_empty, &[0_u8; 32], &[], &[], (2, 0x0400), None);
    vm.load_ne(&cb_img1, Win16Era::Win310, "")?;
    assert!(vm.run(16).is_err());

    // RegisterClass (idx 32) pointing WndProc to offset 0x0030 where WndProc does plain `RETF` (0xCB instead of RETF 10!)
    let mut bad_wp = Vec::new();
    emit_win16_call(&mut bad_wp, 32, &[0x1017, 0x0000]); // RegisterClass(DS:0x0000)
    emit_win16_call(&mut bad_wp, 40, &[0x1017, 0x0020]); // DispatchMessage(DS:0x0020)
    bad_wp.resize(0x30, 0x90);
    bad_wp.push(0xCB);
    let mut wp_data = vec![0_u8; 64];
    wp_data[2..4].copy_from_slice(&0x0030_u16.to_le_bytes());
    wp_data[4..6].copy_from_slice(&0x1007_u16.to_le_bytes());
    wp_data[0x22..0x24].copy_from_slice(&0x000F_u16.to_le_bytes());
    let cb_img2 = build_synth_ne(&bad_wp, &wp_data, &[], &[], (2, 0x0400), None);
    vm.load_ne(&cb_img2, Win16Era::Win310, "")?;
    assert!(vm.run(32).is_err());

    // Invalid trap_ip (< 0x0010 and out of ALL range >= 0x0120)
    for bad_ip in [0x0004_u16, 0x0200_u16] {
        let mut bad_trap = vec![0x9A];
        bad_trap.extend_from_slice(&bad_ip.to_le_bytes());
        bad_trap.extend_from_slice(&Win16State::THUNK_CS_SEL.to_le_bytes());
        let bt_img = build_synth_ne(&bad_trap, &[0_u8; 32], &[], &[], (2, 0x0400), None);
        vm.load_ne(&bt_img, Win16Era::Win310, "")?;
        assert!(vm.run(8).is_err());
    }
    Ok(())
}

fn emit_win16_user_gdi_suite(code: &mut Vec<u8>, ds: u16) {
    emit_win16_call(code, 36, &[0, 1, 0, 0, 0]); // DefWindowProc
    emit_win16_call(code, 26, &[0x2001, ds, 0x0240]); // GetClientRect
    emit_win16_call(code, 27, &[0x2001, ds, 0x0000]); // SetWindowText
    emit_win16_call(code, 33, &[0x2001, 0, 0, 0, 0, 0, 0]); // ScrollWindow
    emit_win16_call(code, 34, &[0x2001, 0, 5, 1]); // SetScrollPos bar=0
    emit_win16_call(code, 34, &[0x2001, 1, 7, 1]); // SetScrollPos bar=1
    emit_win16_call(code, 35, &[0x2001, 0, 0, 100, 1]); // SetScrollRange
    emit_win16_call(code, 38, &[ds, 0x0240, 0, 0, 0, 0]); // PeekMessage NOREMOVE -> 1
    emit_win16_call(code, 38, &[ds, 0x0240, 0, 0, 0, 1]); // PeekMessage REMOVE -> 1
    emit_win16_call(code, 38, &[ds, 0x0240, 0, 0, 0, 1]); // PeekMessage empty -> 0
    emit_win16_call(code, 47, &[1]); // GetClipboardData empty -> 0
    emit_win16_call(code, 46, &[1, ds]); // SetClipboardData(CF_TEXT, ds)
    emit_win16_call(code, 47, &[1]); // GetClipboardData non-empty -> sel!
    emit_win16_call(code, 49, &[0x2001, 0, 8, 16]); // CreateCaret
    emit_win16_call(code, 51, &[10, 20]); // SetCaretPos
    emit_win16_call(code, 52, &[0x2001]); // ShowCaret
    emit_win16_call(code, 50, &[]); // DestroyCaret
    emit_win16_call(code, 61, &[7]); // GetStockObject
    emit_win16_call(code, 57, &[ds, 0x0120, 0, 0, ds, 0x0110]); // WNetAddConnection
    emit_win16_call(code, 56, &[ds, 0x0110, ds, 0x0280, ds, 0x02FE]); // WNetGetConnection
    emit_win16_call(code, 58, &[ds, 0x0110, 1]); // WNetCancelConnection
    emit_win16_call(code, 63, &[0x2001, 1]); // DragAcceptFiles
    emit_win16_call(code, 64, &[0x0D01, 0xFFFF, 0, 0, 0]); // DragQueryFile count
    emit_win16_call(code, 64, &[0x0D01, 0, ds, 0x0280, 32]); // DragQueryFile [0]
    emit_win16_call(code, 65, &[0x0D01]); // DragFinish
    emit_win16_call(code, 25, &[0]); // PostQuitMessage
}

#[test]
fn win16_all_kernel_vfs_user_gdi_shell_and_wnet_apis() -> Result<(), ToolError> {
    // Data layout in DGROUP (0x1017):
    // 0x0000: "KERNEL\0", 0x0010: "USER\0", 0x0020: "GDI\0", 0x0030: "SHELL\0",
    // 0x0040: "TOOLHELP\0", 0x0050: "WFWNET\0", 0x0060: "WINNLS\0", 0x0070: "NONE\0",
    // 0x0080: "WNETGETCONNECTION\0", 0x00A0: "WNETCANCELCONNECTION\0", 0x00C0: "DRAGACCEPTFILES\0", 0x00E0: "BADSYM\0",
    // 0x0100: "W16.TXT\0", 0x0110: "Z:\0", 0x0120: "\SRV\SHR\0", 0x0140: "APP.EXE\0",
    // 0x0200..0x0400: scratch buffers (MSG, RECT, OFSTRUCT, clipboard)
    let mut data = vec![0_u8; 0x0400];
    for (off, s) in [
        (0x0000_usize, &b"KERNEL\0"[..]),
        (0x0010, b"USER\0"),
        (0x0020, b"GDI\0"),
        (0x0030, b"SHELL\0"),
        (0x0040, b"TOOLHELP\0"),
        (0x0050, b"WFWNET\0"),
        (0x0060, b"WINNLS\0"),
        (0x0070, b"NONE\0"),
        (0x0080, b"WNETGETCONNECTION\0"),
        (0x00A0, b"WNETCANCELCONNECTION\0"),
        (0x00C0, b"DRAGACCEPTFILES\0"),
        (0x00E0, b"BADSYM\0"),
        (0x0100, b"W16.TXT\0"),
        (0x0110, b"Z:\0"),
        (0x0120, b"\\\\SRV\\SHR\0"),
        (0x0140, b"APP.EXE\0"),
        (0x0160, b"DRAGFINISH\0"),
        (0x0170, b"WNETADDCONNECTION\0"),
    ] {
        data[off..off + s.len()].copy_from_slice(s);
    }

    let ds = 0x1017_u16;
    let mut code = Vec::new();
    emit_win16_call(&mut code, 18, &[]); // InitTask
    emit_win16_call(&mut code, 41, &[0x2001]); // UpdateWindow BEFORE RegisterClass -> wndproc is None!
    emit_win16_call(&mut code, 1, &[0, 0, 32]); // GlobalAlloc flags=0 (no GMEM_ZEROINIT!)
    emit_win16_call(&mut code, 0, &[]); // GetVersion
    emit_win16_call(&mut code, 5, &[0]); // WaitEvent
    emit_win16_call(&mut code, 8, &[0x1001]); // GetModuleUsage
    emit_win16_call(&mut code, 10, &[0x1007, 0, 0x1001]); // MakeProcInstance
    emit_win16_call(&mut code, 11, &[0x1007, 0]); // FreeProcInstance
    emit_win16_call(&mut code, 20, &[1]); // SetErrorMode
    emit_win16_call(&mut code, 22, &[0]); // GetFreeSpace
    emit_win16_call(&mut code, 55, &[0]); // GetFreeSystemResources
    emit_win16_call(&mut code, 66, &[ds, 0x0300]); // MemManInfo
    emit_win16_call(&mut code, 1, &[0x0040, 0x0002, 0x0000]); // GlobalAlloc 128 KiB zero-init
    emit_win16_call(&mut code, 1, &[0x0000, 0x0020, 0x0000]); // GlobalAlloc 2 MiB -> OOM 0
    emit_win16_call(&mut code, 6, &[ds, 0x0140, ds, 0x0200]); // LoadModule
    emit_win16_call(&mut code, 21, &[ds, 0x0140, 1]); // WinExec
    emit_win16_call(&mut code, 19, &[ds, 0x0000]); // LoadLibrary

    for off in [0x0000_u16, 0x0010, 0x0020, 0x0030, 0x0040, 0x0050, 0x0060, 0x0070] {
        emit_win16_call(&mut code, 7, &[ds, off]); // GetModuleHandle
    }
    for (hmod, ord) in [(1_u16, 166_u16), (1, 169), (1, 207), (2, 284), (6, 512), (6, 517), (6, 518), (9, 999)] {
        emit_win16_call(&mut code, 9, &[hmod, 0, ord]); // GetProcAddress ordinal
    }
    for (hmod, off) in [(2_u16, 0x0080_u16), (6, 0x0080), (6, 0x00A0), (6, 0x0170), (4, 0x00C0), (4, 0x0160), (1, 0x00E0)] {
        emit_win16_call(&mut code, 9, &[hmod, ds, off]); // GetProcAddress name
    }

    // OpenFile (12), LClose (13), LRead (14), LCreat (15), LLSeek (16), LWrite (17)
    emit_win16_call(&mut code, 12, &[ds, 0x0100, ds, 0x0200, 0x1000]); // OF_CREATE -> hfile=10
    emit_win16_call(&mut code, 17, &[10, ds, 0x0000, 4]); // LWrite 4 bytes
    emit_win16_call(&mut code, 16, &[10, 0, 0, 0]); // LLSeek SEEK_SET 0
    emit_win16_call(&mut code, 17, &[10, ds, 0x0000, 2]); // LWrite 2 bytes in-place (entry.len() >= pos + count!)
    emit_win16_call(&mut code, 16, &[10, 0, 0, 0]); // LLSeek SEEK_SET 0
    emit_win16_call(&mut code, 16, &[10, 0, 1, 1]); // LLSeek SEEK_CUR +1
    emit_win16_call(&mut code, 16, &[10, 0xFFFF, 0xFFFF, 2]); // LLSeek SEEK_END -1
    emit_win16_call(&mut code, 14, &[10, ds, 0x0220, 2]); // LRead
    emit_win16_call(&mut code, 14, &[99, ds, 0x0220, 2]); // LRead invalid handle
    emit_win16_call(&mut code, 17, &[10, ds, 0x0000, 0]); // LWrite count=0 truncate
    emit_win16_call(&mut code, 17, &[99, ds, 0x0000, 2]); // LWrite invalid handle
    emit_win16_call(&mut code, 16, &[99, 0, 0, 0]); // LLSeek invalid handle
    emit_win16_call(&mut code, 13, &[10]); // LClose
    emit_win16_call(&mut code, 12, &[ds, 0x0100, ds, 0x0200, 0x0200]); // OF_DELETE ok -> 1
    emit_win16_call(&mut code, 12, &[ds, 0x0100, ds, 0x0200, 0x0200]); // OF_DELETE miss -> 0xFFFF

    emit_win16_user_gdi_suite(&mut code, ds);
    code.extend_from_slice(&[0xB8, 0x00, 0x4C, 0xCD, 0x21]);

    let img = build_synth_ne(&code, &data, &[], &[], (2, 0x1800), None);
    let mut img_no_rsrc = img.clone();
    let restab_bytes = [img_no_rsrc[0x80 + 0x26], img_no_rsrc[0x80 + 0x27]];
    img_no_rsrc[0x80 + 0x24..0x80 + 0x26].copy_from_slice(&restab_bytes);
    let mut vm_nr = DosVm::new(DosEra::Dos400);
    vm_nr.load_ne(&img_no_rsrc, Win16Era::Win300, "")?;
    let mut plain_vm = DosVm::new(DosEra::Dos400);
    plain_vm.push_win16_msg(0x0102, 65, 0); // pmode is None!
    let _ = emu_cov::win16_ne::Win16State::default();
    for era in [Win16Era::Wfw311, Win16Era::Win320Cjk] {
        let mut vm = DosVm::new(DosEra::Dos400);
        vm.load_ne(&img, era, "")?;
        if let Some(pm) = &mut vm.pmode {
            pm.dropped_files.push(String::from(r"C:\DROP.BAT"));
        }
        vm.push_win16_msg(0x0102, 65, 0);
        let res = vm.run(10_000)?;
        assert_eq!(res.exit_code, 0);
    }
    Ok(())
}
