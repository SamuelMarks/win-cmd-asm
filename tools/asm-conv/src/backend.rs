//! Modular per-assembler dialect backends (`NASM`, `FASM`, `JWasm`, `FASMARM`, `LLVM-MC`, `ARMASM`)
//! operating directly on typed [`Operand`], [`MemRef`], [`Expr`], and [`ArmPseudoOp`] IR nodes.

use crate::ast::{
    ArmPseudoOp, BinaryFormat, CanonicalModule, DataWidth, DocBlock, Expr, ExprAtom, MemRef,
    Operand, StrucField,
};
use crate::container::FasmPeMode;
use core::fmt::Write as _;
use wincmd_diag::{CpuIsa, TargetAssembler};

const LF: char = 10 as char;

/// Explicit composition/dispatch trait implemented by each target assembler syntax backend.
pub trait DialectBackend: Sync {
    /// Returns the [`TargetAssembler`] enum identifier for this backend.
    fn target(&self) -> TargetAssembler;

    /// Line-comment prefix token (`";"` or `"//"`).
    fn comment_prefix(&self) -> &'static str {
        ";"
    }

    /// Emits a structured `;; @tag value` documentation block.
    fn emit_doc_block(&self, out: &mut String, doc: &DocBlock) {
        let pfx = self.comment_prefix();
        for (tag, val) in &doc.tags {
            let _ = writeln!(out, "{pfx}{pfx} @{tag} {val}");
        }
    }

    /// Emits an `@include "path"` directive.
    fn emit_include(&self, out: &mut String, path: &str);

    /// Emits a `@global <symbol>` export directive.
    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        module: &CanonicalModule,
        fasm_mode: FasmPeMode,
    );

    /// Emits an `@extern <symbol>, <kind>` import/external directive.
    fn emit_extern(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        symbol: &str,
        kind: &str,
        fasm_mode: FasmPeMode,
    );

    /// Emits a `@const NAME = EXPR` constant definition.
    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr);

    /// Emits a `@struc NAME, EXPECTED_BYTES` record definition with size assertion.
    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    );

    /// Emits initialized `@data` items.
    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    );

    /// Emits zero/uninitialized `@res` storage reservation.
    fn emit_reserve(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    );

    /// Emits power-of-two zero-byte `@align` padding.
    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, active_seg_base: &str);

    /// Emits a procedure-local `.name:` label definition.
    fn emit_local_label(&self, out: &mut String, proc_name: Option<&str>, name: &str) {
        let pname = proc_name.unwrap_or("anon");
        let _ = writeln!(out, "{pname}__{name}:");
    }

    /// Emits a file/global `name:` label definition.
    fn emit_global_label(&self, out: &mut String, name: &str) {
        let _ = writeln!(out, "{name}:");
    }

    /// Emits a single CPU instruction or classified [`ArmPseudoOp`].
    fn emit_instruction(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        proc_name: Option<&str>,
        mnemonic: &str,
        operands: &[Operand],
        arm_pseudo: Option<&ArmPseudoOp>,
    ) {
        emit_common_instruction(
            backend_for(self.target()),
            out,
            module.cpu,
            proc_name,
            mnemonic,
            operands,
            arm_pseudo,
        );
    }

    /// Renders a typed [`Operand`] for this assembler dialect.
    fn format_operand(&self, op: &Operand, cpu: Option<CpuIsa>, proc_name: Option<&str>) -> String {
        format_operand_default(backend_for(self.target()), op, cpu, proc_name)
    }

    /// Renders a typed [`MemRef`] for this assembler dialect.
    fn format_mem(&self, mem: &MemRef, cpu: Option<CpuIsa>, proc_name: Option<&str>) -> String {
        let _ = cpu;
        format_mem_bracket_standard(backend_for(self.target()), mem, proc_name, false)
    }

    /// Renders a typed [`Expr`] for this assembler dialect.
    fn format_expr(&self, expr: &Expr, proc_name: Option<&str>) -> String {
        format_expr_for_target(expr, proc_name, self.target())
    }
}

/// Netwide Assembler (`NASM`) backend targeting `8086`, `286`, `386`, and `x64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NasmBackend;

/// Flat Assembler (`FASM`) backend targeting `8086`, `286`, `386`, and `x64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FasmBackend;

/// `JWasm` (MASM-compatible) backend targeting `8086`, `286`, `386`, and `x64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct JwasmBackend;

/// `FASMARM` backend targeting `ARMv4`, `ARMv7-A` Thumb-2, and `ARM64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FasmArmBackend;

/// `LLVM-MC` (GNU/Clang Unified Assembler Syntax) backend targeting `ARMv4`, `ARMv7-A`, and `ARM64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LlvmMcBackend;

/// Microsoft `armasm` / `armasm64` backend targeting `ARMv4`, `ARMv7-A`, and `ARM64`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArmAsmBackend;

static NASM_BACKEND: NasmBackend = NasmBackend;
static FASM_BACKEND: FasmBackend = FasmBackend;
static JWASM_BACKEND: JwasmBackend = JwasmBackend;
static FASMARM_BACKEND: FasmArmBackend = FasmArmBackend;
static LLVM_MC_BACKEND: LlvmMcBackend = LlvmMcBackend;
static ARMASM_BACKEND: ArmAsmBackend = ArmAsmBackend;

/// Returns the static [`DialectBackend`] implementation corresponding to `target`.
#[must_use]
pub fn backend_for(target: TargetAssembler) -> &'static dyn DialectBackend {
    match target {
        TargetAssembler::Nasm => &NASM_BACKEND,
        TargetAssembler::Fasm => &FASM_BACKEND,
        TargetAssembler::Jwasm => &JWASM_BACKEND,
        TargetAssembler::FasmArm => &FASMARM_BACKEND,
        TargetAssembler::LlvmMc => &LLVM_MC_BACKEND,
        TargetAssembler::ArmAsm => &ARMASM_BACKEND,
    }
}

const fn is_flat_16bit_module(module: &CanonicalModule) -> bool {
    matches!(
        module.format,
        BinaryFormat::Com | BinaryFormat::Com3Part | BinaryFormat::Bin16 | BinaryFormat::Mz16
    ) || (matches!(module.format, BinaryFormat::Include)
        && matches!(module.cpu, Some(CpuIsa::X86_8086 | CpuIsa::X86_286)))
}

const fn is_16bit_unlinked(fmt: BinaryFormat) -> bool {
    matches!(
        fmt,
        BinaryFormat::Com | BinaryFormat::Com3Part | BinaryFormat::Bin16
    )
}

const fn x86_data_kw(width: DataWidth) -> &'static str {
    match width {
        DataWidth::Byte => "db",
        DataWidth::Word => "dw",
        DataWidth::Dword => "dd",
        DataWidth::Qword => "dq",
    }
}

impl DialectBackend for NasmBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::Nasm
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, r#"%include "{path}""#);
    }

    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        module: &CanonicalModule,
        _fasm_mode: FasmPeMode,
    ) {
        if !is_16bit_unlinked(module.format) {
            let _ = writeln!(out, "GLOBAL {symbol}");
        }
    }

    fn emit_extern(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        symbol: &str,
        _kind: &str,
        _fasm_mode: FasmPeMode,
    ) {
        let _ = writeln!(out, "EXTERN {symbol}");
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, "{name} equ {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        let _ = writeln!(out, "STRUC {name}");
        for f in fields {
            let res_kw = match f.width {
                DataWidth::Byte => "resb",
                DataWidth::Word => "resw",
                DataWidth::Dword => "resd",
                DataWidth::Qword => "resq",
            };
            let _ = writeln!(out, "    .{}: {res_kw} {}", f.name, f.count);
        }
        out.push_str("ENDSTRUC");
        out.push(LF);
        let _ = writeln!(out, "%if {name}_size != {expected_size}");
        let _ = writeln!(out, r#"    %error "STRUC {name} size mismatch""#);
        out.push_str("%endif");
        out.push(LF);
        let _ = writeln!(out, "{name}_SIZE equ {expected_size}");
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        let lowered = self.format_expr(items, proc_name);
        let kw = x86_data_kw(width);
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl}: {kw} {lowered}");
        } else {
            let _ = writeln!(out, "    {kw} {lowered}");
        }
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        if is_flat_16bit_module(module) {
            let kw = x86_data_kw(width);
            let _ = writeln!(out, "{label}: times ({cnt}) {kw} 0");
        } else {
            let kw = match width {
                DataWidth::Byte => "resb",
                DataWidth::Word => "resw",
                DataWidth::Dword => "resd",
                DataWidth::Qword => "resq",
            };
            let _ = writeln!(out, "{label}: {kw} {cnt}");
        }
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, _active_seg_base: &str) {
        let _ = writeln!(out, "align {align_bytes}, db 0");
    }

    fn emit_local_label(&self, out: &mut String, _proc_name: Option<&str>, name: &str) {
        let _ = writeln!(out, ".{name}:");
    }

    fn format_mem(&self, mem: &MemRef, _cpu: Option<CpuIsa>, proc_name: Option<&str>) -> String {
        format_mem_bracket_standard(self, mem, proc_name, true)
    }
}

impl DialectBackend for FasmBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::Fasm
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, "include '{path}'");
    }

    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        module: &CanonicalModule,
        fasm_mode: FasmPeMode,
    ) {
        if is_16bit_unlinked(module.format) || module.format == BinaryFormat::Mz16 {
            return;
        }
        let is_direct_pe = (module.format == BinaryFormat::Coff64
            && fasm_mode != FasmPeMode::Coff64)
            || (module.format == BinaryFormat::Coff32 && fasm_mode == FasmPeMode::DirectPe32);
        let skip_public = is_direct_pe
            || (module.format == BinaryFormat::Coff32
                && module.safeseh.as_deref() == Some(symbol));
        if !skip_public {
            let _ = writeln!(out, "public {symbol}");
        }
    }

    fn emit_extern(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        symbol: &str,
        kind: &str,
        fasm_mode: FasmPeMode,
    ) {
        let direct_pe64 = fasm_mode != FasmPeMode::Coff64
            && (module.format == BinaryFormat::Coff64 || module.cpu == Some(CpuIsa::X86_64));
        let direct_pe32 = fasm_mode == FasmPeMode::DirectPe32
            && (module.format == BinaryFormat::Coff32 || module.cpu == Some(CpuIsa::Ia32));
        if direct_pe64 || direct_pe32 {
            return;
        }
        let fkind = match kind {
            "dword" => "dword",
            "qword" => "qword",
            _ => "near",
        };
        let _ = writeln!(out, "extrn '{symbol}' as {symbol}:{fkind}");
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, "{name} = {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        out.push_str("virtual at 0");
        out.push(LF);
        for f in fields {
            let r_kw = match f.width {
                DataWidth::Byte => "rb",
                DataWidth::Word => "rw",
                DataWidth::Dword => "rd",
                DataWidth::Qword => "rq",
            };
            let _ = writeln!(out, "    {name}.{} {r_kw} {}", f.name, f.count);
        }
        let _ = writeln!(out, "    {name}_SIZE = $");
        let _ = writeln!(out, "    assert {name}_SIZE = {expected_size}");
        out.push_str("end virtual");
        out.push(LF);
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        let lowered = self.format_expr(items, proc_name);
        let kw = x86_data_kw(width);
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl}: {kw} {lowered}");
        } else {
            let _ = writeln!(out, "    {kw} {lowered}");
        }
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        if is_flat_16bit_module(module) {
            let elem_bytes = width.byte_size();
            let _ = writeln!(out, "{label}:");
            let _ = writeln!(out, "repeat (({cnt}) * {elem_bytes})");
            out.push_str("    db 0");
            out.push(LF);
            out.push_str("end repeat");
            out.push(LF);
        } else {
            let kw = match width {
                DataWidth::Byte => "rb",
                DataWidth::Word => "rw",
                DataWidth::Dword => "rd",
                DataWidth::Qword => "rq",
            };
            let _ = writeln!(out, "{label} {kw} {cnt}");
        }
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, active_seg_base: &str) {
        let mask = align_bytes - 1;
        let _ = writeln!(
            out,
            "repeat (({align_bytes} - (($ - {active_seg_base}) and {mask})) and {mask})"
        );
        out.push_str("    db 0");
        out.push(LF);
        out.push_str("end repeat");
        out.push(LF);
    }
}

impl DialectBackend for JwasmBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::Jwasm
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, "INCLUDE {path}");
    }

    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        module: &CanonicalModule,
        _fasm_mode: FasmPeMode,
    ) {
        if !is_16bit_unlinked(module.format) {
            let _ = writeln!(out, "PUBLIC {symbol}");
        }
    }

    fn emit_extern(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        symbol: &str,
        kind: &str,
        _fasm_mode: FasmPeMode,
    ) {
        let jkind = match kind {
            "dword" => "DWORD",
            "qword" => "QWORD",
            _ => "PROC",
        };
        let _ = writeln!(out, "EXTRN {symbol}:{jkind}");
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, "{name} EQU {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        let _ = writeln!(out, "{name} STRUCT 1");
        for f in fields {
            let d_kw = match f.width {
                DataWidth::Byte => "DB",
                DataWidth::Word => "DW",
                DataWidth::Dword => "DD",
                DataWidth::Qword => "DQ",
            };
            if f.count == 1 {
                let _ = writeln!(out, "    {} {d_kw} ?", f.name);
            } else {
                let _ = writeln!(out, "    {} {d_kw} {} DUP(?)", f.name, f.count);
            }
        }
        let _ = writeln!(out, "{name} ENDS");
        let _ = writeln!(out, "{name}_SIZE EQU SIZEOF {name}");
        let _ = writeln!(out, ".ERRNZ (SIZEOF {name} - {expected_size})");
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        let lowered = self.format_expr(items, proc_name);
        let kw = match width {
            DataWidth::Byte => "DB",
            DataWidth::Word => "DW",
            DataWidth::Dword => "DD",
            DataWidth::Qword => "DQ",
        };
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl} {kw} {lowered}");
        } else {
            let _ = writeln!(out, "    {kw} {lowered}");
        }
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        let kw = match width {
            DataWidth::Byte => "DB",
            DataWidth::Word => "DW",
            DataWidth::Dword => "DD",
            DataWidth::Qword => "DQ",
        };
        let fill = if is_flat_16bit_module(module) {
            "0"
        } else {
            "?"
        };
        let _ = writeln!(out, "{label} {kw} ({cnt}) DUP({fill})");
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, active_seg_base: &str) {
        let mask = align_bytes - 1;
        let _ = writeln!(
            out,
            "DB (({align_bytes} - (($ - {active_seg_base}) AND {mask})) AND {mask}) DUP(0)"
        );
    }

    fn emit_instruction(
        &self,
        out: &mut String,
        module: &CanonicalModule,
        proc_name: Option<&str>,
        mnemonic: &str,
        operands: &[Operand],
        arm_pseudo: Option<&ArmPseudoOp>,
    ) {
        if matches!(module.cpu, Some(CpuIsa::X86_8086 | CpuIsa::X86_286))
            && mnemonic == "retf"
            && operands.is_empty()
        {
            let _ = writeln!(out, "    db 0CBh");
            return;
        }
        if mnemonic.eq_ignore_ascii_case("endbr64") && operands.is_empty() {
            let _ = writeln!(out, "    DB 0F3h, 0Fh, 1Eh, 0FAh");
            return;
        }
        emit_common_instruction(
            self,
            out,
            module.cpu,
            proc_name,
            mnemonic,
            operands,
            arm_pseudo,
        );
    }

    fn format_mem(&self, mem: &MemRef, cpu: Option<CpuIsa>, proc_name: Option<&str>) -> String {
        let wb = if mem.pre_index_wb { "!" } else { "" };
        let bracket = if mem.rip_rel {
            let sym = self.format_expr(&mem.addr, proc_name);
            format!("[{sym}]{wb}")
        } else if let Some(seg) = mem.seg {
            let expr = self.format_expr(&mem.addr, proc_name);
            format!("{}[{expr}]{wb}", seg.as_prefix())
        } else {
            let rw = self.format_expr(&mem.addr, proc_name);
            if matches!(cpu, Some(CpuIsa::X86_8086 | CpuIsa::X86_286))
                && !mem.pre_index_wb
                && !mem.addr.has_16bit_addr_reg()
            {
                format!("ds:[{rw}]")
            } else {
                format!("[{rw}]{wb}")
            }
        };
        if let Some(sz) = mem.size {
            format!("{} {bracket}", sz.jwasm_ptr_kw())
        } else {
            bracket
        }
    }
}

impl DialectBackend for FasmArmBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::FasmArm
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, "include '{path}'");
    }

    fn emit_global(
        &self,
        _out: &mut String,
        _symbol: &str,
        _module: &CanonicalModule,
        _fasm_mode: FasmPeMode,
    ) {
    }

    fn emit_extern(
        &self,
        _out: &mut String,
        _module: &CanonicalModule,
        _symbol: &str,
        _kind: &str,
        _fasm_mode: FasmPeMode,
    ) {
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, "{name} = {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        out.push_str("virtual at 0");
        out.push(LF);
        for f in fields {
            let r_kw = match f.width {
                DataWidth::Byte => "rb",
                DataWidth::Word => "rh",
                DataWidth::Dword => "rw",
                DataWidth::Qword => "rd",
            };
            let _ = writeln!(out, "    {name}.{} = ${LF}    {r_kw} {}", f.name, f.count);
        }
        let _ = writeln!(out, "    {name}_SIZE = $");
        let _ = writeln!(out, "    assert {name}_SIZE = {expected_size}");
        out.push_str("end virtual");
        out.push(LF);
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        let lowered = self.format_expr(items, proc_name);
        let kw = match width {
            DataWidth::Byte => "db",
            DataWidth::Word => "dh",
            DataWidth::Dword => "dw",
            DataWidth::Qword => "dd",
        };
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl}: {kw} {lowered}");
        } else {
            let _ = writeln!(out, "    {kw} {lowered}");
        }
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        let kw = match width {
            DataWidth::Byte => "rb",
            DataWidth::Word => "rh",
            DataWidth::Dword => "rw",
            DataWidth::Qword => "rd",
        };
        let _ = writeln!(out, "{label} {kw} {cnt}");
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, _active_seg_base: &str) {
        let _ = writeln!(out, "    align {align_bytes}");
    }
}

impl DialectBackend for LlvmMcBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::LlvmMc
    }

    fn comment_prefix(&self) -> &'static str {
        "//"
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, r#".include "{path}""#);
    }

    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        _module: &CanonicalModule,
        _fasm_mode: FasmPeMode,
    ) {
        let _ = writeln!(out, ".global {symbol}");
    }

    fn emit_extern(
        &self,
        _out: &mut String,
        _module: &CanonicalModule,
        _symbol: &str,
        _kind: &str,
        _fasm_mode: FasmPeMode,
    ) {
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, ".equ {name}, {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        let mut offset = 0_usize;
        for f in fields {
            let _ = writeln!(out, ".equ {name}_{}, {offset}", f.name);
            offset += f.width.byte_size() * f.count;
        }
        let _ = writeln!(out, ".equ {name}_SIZE, {expected_size}");
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl}:");
        }
        let kw = match width {
            DataWidth::Byte => ".byte",
            DataWidth::Word => ".hword",
            DataWidth::Dword => ".word",
            DataWidth::Qword => ".xword",
        };
        let lowered = self.format_expr(items, proc_name);
        let gas_items = if width == DataWidth::Byte {
            expand_string_bytes_for_gas(&lowered)
        } else {
            lowered
        };
        let _ = writeln!(out, "    {kw} {gas_items}");
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        let elem_bytes = width.byte_size();
        let _ = writeln!(out, "{label}: .space (({cnt}) * {elem_bytes}), 0");
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, _active_seg_base: &str) {
        let p2 = align_bytes.trailing_zeros();
        let _ = writeln!(out, "    .p2align {p2}, 0");
    }

    fn emit_local_label(&self, out: &mut String, proc_name: Option<&str>, name: &str) {
        let pname = proc_name.unwrap_or("anon");
        let _ = writeln!(out, ".L{pname}__{name}:");
    }
}

impl DialectBackend for ArmAsmBackend {
    fn target(&self) -> TargetAssembler {
        TargetAssembler::ArmAsm
    }

    fn emit_include(&self, out: &mut String, path: &str) {
        let _ = writeln!(out, "INCLUDE {path}");
    }

    fn emit_global(
        &self,
        out: &mut String,
        symbol: &str,
        _module: &CanonicalModule,
        _fasm_mode: FasmPeMode,
    ) {
        let _ = writeln!(out, "    EXPORT {symbol}");
    }

    fn emit_extern(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        symbol: &str,
        _kind: &str,
        _fasm_mode: FasmPeMode,
    ) {
        let _ = writeln!(out, "    IMPORT {symbol}");
    }

    fn emit_const(&self, out: &mut String, name: &str, expr: &Expr) {
        let lowered = self.format_expr(expr, None);
        let _ = writeln!(out, "{name} EQU {lowered}");
    }

    fn emit_struc(
        &self,
        out: &mut String,
        name: &str,
        expected_size: usize,
        fields: &[StrucField],
    ) {
        let mut offset = 0_usize;
        for f in fields {
            let _ = writeln!(out, "{name}_{} EQU {offset}", f.name);
            offset += f.width.byte_size() * f.count;
        }
        let _ = writeln!(out, "{name}_SIZE EQU {expected_size}");
    }

    fn emit_data(
        &self,
        out: &mut String,
        label: Option<&str>,
        width: DataWidth,
        items: &Expr,
        proc_name: Option<&str>,
    ) {
        let lowered = self.format_expr(items, proc_name);
        let kw = match width {
            DataWidth::Byte => "DCB",
            DataWidth::Word => "DCW",
            DataWidth::Dword => "DCD",
            DataWidth::Qword => "DCQ",
        };
        if let Some(lbl) = label {
            let _ = writeln!(out, "{lbl} {kw} {lowered}");
        } else {
            let _ = writeln!(out, "    {kw} {lowered}");
        }
    }

    fn emit_reserve(
        &self,
        out: &mut String,
        _module: &CanonicalModule,
        label: &str,
        width: DataWidth,
        count: &Expr,
    ) {
        let cnt = self.format_expr(count, None);
        let elem_bytes = width.byte_size();
        let _ = writeln!(out, "{label} SPACE (({cnt}) * {elem_bytes})");
    }

    fn emit_align_zero(&self, out: &mut String, align_bytes: usize, _active_seg_base: &str) {
        let _ = writeln!(out, "    ALIGN {align_bytes}");
    }

    fn emit_local_label(&self, out: &mut String, proc_name: Option<&str>, name: &str) {
        let pname = proc_name.unwrap_or("anon");
        let _ = writeln!(out, "|{pname}__{name}|");
    }

    fn emit_global_label(&self, out: &mut String, name: &str) {
        let _ = writeln!(out, "{name}");
    }
}

fn expand_string_bytes_for_gas(items: &str) -> String {
    let mut out = String::with_capacity(items.len() * 2);
    let mut in_dq = false;
    let mut first_in_str = true;
    for b in items.bytes() {
        if b == b'"' {
            in_dq = !in_dq;
            first_in_str = true;
        } else if in_dq {
            if !first_in_str {
                out.push_str(", ");
            }
            let _ = write!(out, "0x{b:02X}");
            first_in_str = false;
        } else {
            out.push(char::from(b));
        }
    }
    out
}

fn format_mem_bracket_standard(
    backend: &dyn DialectBackend,
    mem: &MemRef,
    proc_name: Option<&str>,
    keep_rel_kw: bool,
) -> String {
    let wb = if mem.pre_index_wb { "!" } else { "" };
    let bracket = if mem.rip_rel {
        let sym = backend.format_expr(&mem.addr, proc_name);
        if keep_rel_kw {
            format!("[rel {sym}]{wb}")
        } else {
            format!("[{sym}]{wb}")
        }
    } else if let Some(seg) = mem.seg {
        let expr = backend.format_expr(&mem.addr, proc_name);
        format!("[{}{expr}]{wb}", seg.as_prefix())
    } else {
        let rw = backend.format_expr(&mem.addr, proc_name);
        format!("[{rw}]{wb}")
    };
    if let Some(sz) = mem.size {
        format!("{} {bracket}", sz.canonical_kw())
    } else {
        bracket
    }
}

fn format_operand_default(
    backend: &dyn DialectBackend,
    op: &Operand,
    cpu: Option<CpuIsa>,
    proc_name: Option<&str>,
) -> String {
    let target = backend.target();
    match op {
        Operand::AddrOf(inner) => {
            let rw = backend.format_expr(inner, proc_name);
            if target == TargetAssembler::Jwasm {
                format!("OFFSET {rw}")
            } else {
                rw
            }
        }
        Operand::ShortTarget(inner) => {
            let rw = backend.format_expr(inner, proc_name);
            format!("short {rw}")
        }
        Operand::FarMem(mem) => {
            let rendered = backend.format_mem(mem, cpu, proc_name);
            match target {
                TargetAssembler::Fasm => format!("dword {rendered}"),
                TargetAssembler::Jwasm => format!("DWORD PTR {rendered}"),
                _ => format!("far {rendered}"),
            }
        }
        Operand::FarExpr(expr) => {
            let rendered = backend.format_expr(expr, proc_name);
            match target {
                TargetAssembler::Fasm => format!("dword {rendered}"),
                TargetAssembler::Jwasm => format!("DWORD PTR {rendered}"),
                _ => format!("far {rendered}"),
            }
        }
        Operand::SizedExpr { size, expr } => {
            let rendered = backend.format_expr(expr, proc_name);
            if target == TargetAssembler::Jwasm {
                format!("{} {rendered}", size.jwasm_ptr_kw())
            } else {
                format!("{} {rendered}", size.canonical_kw())
            }
        }
        Operand::Mem(mem) => backend.format_mem(mem, cpu, proc_name),
        Operand::ImmHash(imm) => {
            let rendered = backend.format_expr(imm, proc_name);
            if target == TargetAssembler::FasmArm {
                rendered
            } else {
                format!("#{rendered}")
            }
        }
        Operand::BraceList(list) => {
            let rendered = backend.format_expr(list, proc_name);
            format!("{{{rendered}}}")
        }
        Operand::Expr(expr) => backend.format_expr(expr, proc_name),
    }
}

/// Renders a typed [`Expr`] for `target`, rewriting hex literals (`0x1A` -> `01Ah` on `JWasm`),
/// local label tokens (`.lbl`), and struct field separators (`.` -> `_` on `LLVM-MC`/`ARMASM`).
#[must_use]
pub fn format_expr_for_target(
    expr: &Expr,
    proc_name: Option<&str>,
    target: TargetAssembler,
) -> String {
    let mut out = String::new();
    for atom in &expr.atoms {
        match atom {
            ExprAtom::Quoted(q) | ExprAtom::Word(q) | ExprAtom::Punct(q) => out.push_str(q),
            ExprAtom::HexLit { upper_x, digits } => {
                if target == TargetAssembler::Jwasm {
                    let _ = write!(out, "0{digits}h");
                } else {
                    out.push_str(if *upper_x { "0X" } else { "0x" });
                    out.push_str(digits);
                }
            }
            ExprAtom::LocalLabel(local) => {
                let pname = proc_name.unwrap_or("anon");
                match target {
                    TargetAssembler::Nasm => {
                        out.push('.');
                        out.push_str(local);
                    }
                    TargetAssembler::Fasm | TargetAssembler::Jwasm | TargetAssembler::FasmArm => {
                        let _ = write!(out, "{pname}__{local}");
                    }
                    TargetAssembler::LlvmMc => {
                        let _ = write!(out, ".L{pname}__{local}");
                    }
                    TargetAssembler::ArmAsm => {
                        let _ = write!(out, "|{pname}__{local}|");
                    }
                }
            }
            ExprAtom::MemberDot => {
                if matches!(target, TargetAssembler::LlvmMc | TargetAssembler::ArmAsm) {
                    out.push('_');
                } else {
                    out.push('.');
                }
            }
            ExprAtom::SegBase => out.push_str("$$"),
            ExprAtom::CurrentPc => out.push('$'),
        }
    }
    out
}

fn emit_common_instruction(
    backend: &dyn DialectBackend,
    out: &mut String,
    cpu: Option<CpuIsa>,
    proc_name: Option<&str>,
    mnemonic: &str,
    operands: &[Operand],
    arm_pseudo: Option<&ArmPseudoOp>,
) {
    if mnemonic.eq_ignore_ascii_case("endbr64") && operands.is_empty() {
        let _ = writeln!(out, "    db 0xF3, 0x0F, 0x1E, 0xFA");
        return;
    }

    if matches!(
        cpu,
        Some(CpuIsa::ArmV4 | CpuIsa::ArmV7 | CpuIsa::Arm64)
    ) && let Some(pseudo) = arm_pseudo
    {
        emit_arm_pseudo_op(backend, out, cpu, proc_name, pseudo);
        return;
    }

    if operands.is_empty() {
        let _ = writeln!(out, "    {mnemonic}");
        return;
    }

    let target = backend.target();
    let lowered_ops: Vec<String> = operands
        .iter()
        .map(|op| backend.format_operand(op, cpu, proc_name))
        .collect();
    if matches!(cpu, Some(CpuIsa::X86_8086 | CpuIsa::X86_286))
        && matches!(target, TargetAssembler::Nasm | TargetAssembler::Fasm)
        && lowered_ops.len() == 1
        && is_x86_cond_jump(mnemonic)
        && !matches!(operands.first(), Some(Operand::ShortTarget(_)))
    {
        let _ = writeln!(out, "    {mnemonic} short {}", lowered_ops[0]);
        return;
    }
    let _ = writeln!(out, "    {mnemonic} {}", lowered_ops.join(", "));
}

fn emit_arm_pseudo_op(
    backend: &dyn DialectBackend,
    out: &mut String,
    cpu: Option<CpuIsa>,
    proc_name: Option<&str>,
    pseudo: &ArmPseudoOp,
) {
    let target = backend.target();
    match pseudo {
        ArmPseudoOp::Uxtw { rd, rn } => {
            let wd = match rd.as_bytes() {
                [b'x' | b'X', ..] => format!("w{}", &rd[1..]),
                _ => rd.clone(),
            };
            let _ = writeln!(out, "    mov {wd}, {rn}");
        }
        ArmPseudoOp::AdrSym { rd, sym } => {
            let sym_str = backend.format_expr(sym, proc_name);
            emit_arm_adr_sym(out, cpu, rd, &sym_str, target);
        }
        ArmPseudoOp::MovImm32 { rd, imm } => {
            emit_arm_mov_imm32(backend, out, cpu, rd, imm, proc_name);
        }
        ArmPseudoOp::LdrSym32 { rt, sym } => {
            let sym_str = backend.format_expr(sym, proc_name);
            emit_arm_adr_sym(out, cpu, rt, &sym_str, target);
            let _ = writeln!(out, "    ldr {rt}, [{rt}]");
        }
        ArmPseudoOp::StrSym32 { rt, tmp, sym } => {
            let sym_str = backend.format_expr(sym, proc_name);
            emit_arm_adr_sym(out, cpu, tmp, &sym_str, target);
            let _ = writeln!(out, "    str {rt}, [{tmp}]");
        }
        ArmPseudoOp::CallIat { sym } => {
            let sym_str = backend.format_expr(sym, proc_name);
            emit_arm_call_iat(out, cpu, &sym_str, target);
        }
        ArmPseudoOp::PacProlog => {
            let imm = if target == TargetAssembler::FasmArm {
                "25"
            } else {
                "#25"
            };
            let _ = writeln!(out, "    hint {imm}");
        }
        ArmPseudoOp::PacEpilog => {
            let imm = if target == TargetAssembler::FasmArm {
                "29"
            } else {
                "#29"
            };
            let _ = writeln!(out, "    hint {imm}");
        }
        ArmPseudoOp::BtiLanding => {
            let imm = if target == TargetAssembler::FasmArm {
                "34"
            } else {
                "#34"
            };
            let _ = writeln!(out, "    hint {imm}");
        }
    }
}

fn emit_arm_adr_sym(
    out: &mut String,
    cpu: Option<CpuIsa>,
    rd: &str,
    sym: &str,
    target: TargetAssembler,
) {
    match (cpu, target) {
        (Some(CpuIsa::ArmV4), TargetAssembler::FasmArm) => {
            let _ = writeln!(
                out,
                "if defined __WINCMD_THUMB2{LF}    movw {rd}, ({sym}) and 0xFFFF{LF}    movt {rd}, (({sym}) shr 16) and 0xFFFF{LF}else{LF}    mov {rd}, ({sym}) and 0xFF{LF}    orr {rd}, {rd}, ({sym}) and 0xFF00{LF}    orr {rd}, {rd}, ({sym}) and 0xFF0000{LF}    orr {rd}, {rd}, ({sym}) and 0xFF000000{LF}end if"
            );
        }
        (Some(CpuIsa::ArmV4), TargetAssembler::LlvmMc) => {
            let _ = writeln!(
                out,
                ".ifdef __WINCMD_THUMB2{LF}    movw {rd}, :lower16:{sym}{LF}    movt {rd}, :upper16:{sym}{LF}.else{LF}    ldr {rd}, ={sym}{LF}.endif"
            );
        }
        (Some(CpuIsa::ArmV4), _) => {
            let _ = writeln!(out, "    ldr {rd}, ={sym}");
        }
        (Some(CpuIsa::ArmV7), TargetAssembler::FasmArm) => {
            let _ = writeln!(
                out,
                "    movw {rd}, ({sym}) and 0xFFFF{LF}    movt {rd}, (({sym}) shr 16) and 0xFFFF"
            );
        }
        (Some(CpuIsa::ArmV7), TargetAssembler::LlvmMc) => {
            let _ = writeln!(
                out,
                "    movw {rd}, :lower16:{sym}{LF}    movt {rd}, :upper16:{sym}"
            );
        }
        (Some(CpuIsa::ArmV7), _) => {
            let _ = writeln!(out, "    movw {rd}, {sym}{LF}    movt {rd}, {sym}");
        }
        (Some(CpuIsa::Arm64), TargetAssembler::FasmArm) => {
            let _ = writeln!(
                out,
                "    adrp {rd}, ({sym} - ((rva {sym}) and 0xFFF) + ((rva $) and 0xFFF)){LF}    add {rd}, {rd}, (rva {sym}) and 0xFFF"
            );
        }
        (_, TargetAssembler::LlvmMc) => {
            let _ = writeln!(
                out,
                "    adrp {rd}, {sym}{LF}    add {rd}, {rd}, :lo12:{sym}"
            );
        }
        _ => {
            let _ = writeln!(out, "    adrp {rd}, {sym}{LF}    add {rd}, {rd}, {sym}");
        }
    }
}

fn emit_arm_mov_imm32(
    backend: &dyn DialectBackend,
    out: &mut String,
    cpu: Option<CpuIsa>,
    rd: &str,
    imm: &Expr,
    proc_name: Option<&str>,
) {
    let target = backend.target();
    let pfx = if target == TargetAssembler::FasmArm {
        ""
    } else {
        "#"
    };
    if let Some(val) = imm.as_u32_literal() {
        match cpu {
            Some(CpuIsa::ArmV4) => {
                let b0 = val & 0xFF;
                let _ = writeln!(out, "    mov {rd}, {pfx}0x{b0:02X}");
                for shift in [8_u32, 16, 24] {
                    let part = val & (0xFF << shift);
                    if part != 0 {
                        let _ = writeln!(out, "    orr {rd}, {rd}, {pfx}0x{part:08X}");
                    }
                }
            }
            Some(CpuIsa::ArmV7) => {
                let lo = val & 0xFFFF;
                let hi = (val >> 16) & 0xFFFF;
                let _ = writeln!(out, "    movw {rd}, {pfx}0x{lo:04X}");
                if hi != 0 {
                    let _ = writeln!(out, "    movt {rd}, {pfx}0x{hi:04X}");
                }
            }
            _ => {
                let lo = val & 0xFFFF;
                let hi = (val >> 16) & 0xFFFF;
                let _ = writeln!(out, "    movz {rd}, {pfx}0x{lo:04X}");
                if hi != 0 {
                    let _ = writeln!(out, "    movk {rd}, {pfx}0x{hi:04X}, lsl {pfx}16");
                }
            }
        }
        return;
    }
    let expr = backend.format_expr(imm, proc_name);
    let (and_op, shr_op) = if target == TargetAssembler::FasmArm {
        ("and", "shr")
    } else {
        ("&", ">>")
    };
    match cpu {
        Some(CpuIsa::ArmV4) => {
            let _ = writeln!(
                out,
                "    mov {rd}, {pfx}(({expr}) {and_op} 0xFF){LF}    orr {rd}, {rd}, {pfx}(({expr}) {and_op} 0xFF00){LF}    orr {rd}, {rd}, {pfx}(({expr}) {and_op} 0xFF0000){LF}    orr {rd}, {rd}, {pfx}(({expr}) {and_op} 0xFF000000)"
            );
        }
        Some(CpuIsa::ArmV7) => {
            let _ = writeln!(
                out,
                "    movw {rd}, {pfx}(({expr}) {and_op} 0xFFFF){LF}    movt {rd}, {pfx}((({expr}) {shr_op} 16) {and_op} 0xFFFF)"
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "    movz {rd}, {pfx}(({expr}) {and_op} 0xFFFF){LF}    movk {rd}, {pfx}((({expr}) {shr_op} 16) {and_op} 0xFFFF), lsl {pfx}16"
            );
        }
    }
}

fn emit_arm_call_iat(out: &mut String, cpu: Option<CpuIsa>, sym: &str, target: TargetAssembler) {
    match cpu {
        Some(CpuIsa::ArmV4) => {
            emit_arm_adr_sym(out, cpu, "r12", sym, target);
            let _ = writeln!(out, "    ldr r12, [r12]{LF}    mov lr, pc{LF}    bx r12");
        }
        Some(CpuIsa::ArmV7) => {
            emit_arm_adr_sym(out, cpu, "r12", sym, target);
            let _ = writeln!(out, "    ldr r12, [r12]{LF}    blx r12");
        }
        _ => match target {
            TargetAssembler::FasmArm => {
                let _ = writeln!(
                    out,
                    "    adrp x16, ({sym} - ((rva {sym}) and 0xFFF) + ((rva $) and 0xFFF)){LF}    ldr x16, [x16, (rva {sym}) and 0xFFF]{LF}    blr x16"
                );
            }
            TargetAssembler::LlvmMc => {
                let _ = writeln!(
                    out,
                    "    adrp x16, {sym}{LF}    ldr x16, [x16, :lo12:{sym}]{LF}    blr x16"
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "    adrp x16, {sym}{LF}    ldr x16, [x16, {sym}]{LF}    blr x16"
                );
            }
        },
    }
}

fn is_x86_cond_jump(mnem: &str) -> bool {
    matches!(
        mnem.to_ascii_lowercase().as_str(),
        "jo" | "jno"
            | "jb"
            | "jnb"
            | "jae"
            | "jc"
            | "jnc"
            | "je"
            | "jz"
            | "jne"
            | "jnz"
            | "jbe"
            | "jna"
            | "ja"
            | "jnbe"
            | "js"
            | "jns"
            | "jp"
            | "jpe"
            | "jnp"
            | "jpo"
            | "jl"
            | "jnge"
            | "jge"
            | "jnl"
            | "jle"
            | "jng"
            | "jg"
            | "jnle"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{parse_canonical, parse_expr, parse_operand};

    #[test]
    fn backends_render_operands_and_arm_pseudos_across_all_targets() -> Result<(), wincmd_diag::ToolError> {
        let src = "@cpu arm64\n@format arm64_pe\n@include \"inc/hdr.inc\"\n@global p\n@extern __imp_ExitProcess, qword\n@struc AllWidths, 15\n@field fb, byte, 1\n@field fw, word, 1\n@field fd, dword, 1\n@field fq, qword, 1\n@endstruc\n@section text\ntop_lbl:\n@align 8\n@proc p\n    pac_prolog\n    bti_c\n    adr_sym x0, g_val\n    mov_imm32 w1, 0x12345678\n    uxtw x0, w1\n    uxtw X2, w3\n    uxtw w4, w5\n    ldr x0, [x1, #8]\n    ldr_sym32 w0, g_val\n    str_sym32 w0, x9, g_val\n    call_iat __imp_ExitProcess\n    pac_epilog\n    ret\n@endproc\n@section rdata\n@data dq g_ro, 1\n@section data\n@data dd g_val, 0\n@section bss\n@res byte g_byte, 4\n@res word g_half, 2\n@res qword g_quad, 1\n";
        let m = parse_canonical("pseudo.asm", src)?;
        for t in [
            TargetAssembler::FasmArm,
            TargetAssembler::LlvmMc,
            TargetAssembler::ArmAsm,
        ] {
            let text = crate::lower::lower_module(&m, t)?;
            assert!(text.contains("ldr w0, [w0]"));
            assert!(text.contains("str w0, [x9]"));
            assert!(text.contains("hint"));
        }

        let g16_src = "@cpu 8086\n@format com\n@global g16_sym\n@align 4\nret\n";
        let x16 = parse_canonical("g16.asm", g16_src)?;
        for t in [TargetAssembler::Nasm, TargetAssembler::Fasm, TargetAssembler::Jwasm] {
            assert!(crate::lower::lower_module(&x16, t).is_ok());
        }
        let e64_src = "@extern ext_q, qword\n@extern ext_fn, proc\n@struc W64, 10\n@field fw, word, 1\n@field fq, qword, 1\n@endstruc\n";
        let x64_inc = parse_canonical("e64.inc", e64_src)?;
        for t in [TargetAssembler::Nasm, TargetAssembler::Fasm, TargetAssembler::Jwasm] {
            assert!(crate::lower::lower_module(&x64_inc, t).is_ok());
        }
        let fasm_ext = crate::lower::lower_module(&x64_inc, TargetAssembler::Fasm)?;
        assert!(fasm_ext.contains(":qword"));
        assert!(fasm_ext.contains(":near"));

        let op_short = parse_operand("short .near_lbl");
        assert_eq!(
            NasmBackend.format_operand(&op_short, Some(CpuIsa::X86_8086), Some("p")),
            "short .near_lbl"
        );
        let op_far = parse_operand("0x0040:0x0010");
        assert_eq!(
            NasmBackend.format_operand(&op_far, Some(CpuIsa::X86_8086), None),
            "0x0040:0x0010"
        );
        let op_farmem = parse_operand("far [bx]");
        assert_eq!(
            FasmBackend.format_operand(&op_farmem, Some(CpuIsa::X86_8086), None),
            "dword [bx]"
        );
        assert_eq!(
            NasmBackend.format_operand(&op_farmem, Some(CpuIsa::X86_8086), None),
            "far [bx]"
        );
        assert_eq!(
            JwasmBackend.format_operand(&op_farmem, Some(CpuIsa::X86_8086), None),
            "DWORD PTR [bx]"
        );
        let op_brace = parse_operand("{r4, lr}");
        assert_eq!(
            FasmArmBackend.format_operand(&op_brace, Some(CpuIsa::ArmV7), None),
            "{r4, lr}"
        );

        let op_mem = parse_operand("word [cs:bx]");
        assert_eq!(
            FasmBackend.format_operand(&op_mem, Some(CpuIsa::X86_8086), None),
            "word [cs:bx]"
        );

        let op_far = parse_operand("far some_sym");
        assert_eq!(
            FasmBackend.format_operand(&op_far, Some(CpuIsa::X86_8086), None),
            "dword some_sym"
        );
        assert_eq!(
            JwasmBackend.format_operand(&op_far, Some(CpuIsa::X86_8086), None),
            "DWORD PTR some_sym"
        );
        assert_eq!(
            NasmBackend.format_operand(&op_far, Some(CpuIsa::X86_8086), None),
            "far some_sym"
        );

        let op_sz = parse_operand("dword sym_expr");
        assert_eq!(
            JwasmBackend.format_operand(&op_sz, Some(CpuIsa::Ia32), None),
            "DWORD PTR sym_expr"
        );
        assert_eq!(
            NasmBackend.format_operand(&op_sz, Some(CpuIsa::Ia32), None),
            "dword sym_expr"
        );

        let expr = parse_expr("0X2A + .lbl + S.f + ($ - $$)");
        assert_eq!(
            JwasmBackend.format_expr(&expr, Some("fn1")),
            "02Ah + fn1__lbl + S.f + ($ - $$)"
        );
        assert_eq!(
            ArmAsmBackend.format_expr(&expr, Some("fn1")),
            "0X2A + |fn1__lbl| + S_f + ($ - $$)"
        );
        Ok(())
    }
}
