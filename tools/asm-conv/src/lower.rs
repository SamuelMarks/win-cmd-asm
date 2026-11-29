//! Lossless multi-assembler lowering orchestrator (`CanonicalModule` -> [`crate::container`]
//! + [`DialectBackend`]).

use crate::ast::{BinaryFormat, CanonicalModule, ProcKind, Stmt, TopItem};
use crate::backend::{DialectBackend, backend_for, format_expr_for_target};
use crate::container::{
    FasmPeMode, ProcEmitReq, SectionState, emit_module_preamble, emit_module_trailer,
    emit_proc_epilogue, emit_proc_prologue, emit_win64_epilog_ret, finalize_module_sections,
    switch_module_section,
};
use crate::parser::parse_expr;
use core::fmt::Write as _;
use wincmd_diag::{SourceSpan, TargetAssembler, ToolError};

/// Lowers a parsed [`CanonicalModule`] into native source text for `target`.
///
/// # Errors
///
/// Returns [`ToolError::Lowering`] if the module's `@cpu` or `@format` is incompatible
/// with `target`, or if a construct cannot be represented cleanly.
pub fn lower_module(
    module: &CanonicalModule,
    target: TargetAssembler,
) -> Result<String, ToolError> {
    lower_module_with_frames(module, None, target)
}

/// Lowers `module` into native assembler syntax, optionally using a pre-collected list of
/// `Win64Frame` / ARM procedures (including transitively `@include`d modules in exact `.text` order).
///
/// # Errors
///
/// Returns [`ToolError::Lowering`] if the module's `@cpu` or `@format` is incompatible
/// with `target`, or if a construct cannot be represented cleanly.
pub fn lower_module_with_frames(
    module: &CanonicalModule,
    ordered_win64_frames: Option<&[(String, u32, Vec<String>)]>,
    target: TargetAssembler,
) -> Result<String, ToolError> {
    lower_module_inner(module, ordered_win64_frames, target, FasmPeMode::Default)
}

/// Lowers an `IA-32` `Coff32` module into a direct, linker-free `FASM` `PE32` executable source.
///
/// # Errors
///
/// Returns [`ToolError::Lowering`] if `module` cannot be lowered for `FASM`.
pub fn lower_module_fasm_pe32(module: &CanonicalModule) -> Result<String, ToolError> {
    lower_module_inner(module, None, TargetAssembler::Fasm, FasmPeMode::DirectPe32)
}

/// Lowers an `x86-64` `Coff64` module into a linkable `FASM` `MS64 COFF` object source.
///
/// # Errors
///
/// Returns [`ToolError::Lowering`] if `module` cannot be lowered for `FASM` COFF64.
pub fn lower_module_fasm_coff64(
    module: &CanonicalModule,
    ordered_win64_frames: Option<&[(String, u32, Vec<String>)]>,
) -> Result<String, ToolError> {
    lower_module_inner(
        module,
        ordered_win64_frames,
        TargetAssembler::Fasm,
        FasmPeMode::Coff64,
    )
}

/// Rewrites hex literals (`0x1A` -> `01Ah` on `JWasm`), local labels (`.lbl`), and struct
/// field separators (`.` -> `_` on `LLVM-MC`/`ARMASM`) using the typed [`Expr`](crate::ast::Expr) pipeline.
#[must_use]
pub fn rewrite_expr_tokens(expr: &str, proc_name: Option<&str>, target: TargetAssembler) -> String {
    let parsed = parse_expr(expr);
    format_expr_for_target(&parsed, proc_name, target)
}

fn lower_module_inner(
    module: &CanonicalModule,
    ordered_win64_frames: Option<&[(String, u32, Vec<String>)]>,
    target: TargetAssembler,
    fasm_mode: FasmPeMode,
) -> Result<String, ToolError> {
    let file_span = SourceSpan::new(&module.file_path, 1, 1);
    if let Some(isa) = module.cpu {
        if !target.supports_isa(isa) {
            return Err(ToolError::Lowering {
                span: file_span,
                assembler: target,
                message: format!("assembler `{target}` does not target CPU ISA `{isa}`"),
            });
        }
    } else if module.format != BinaryFormat::Include {
        return Err(ToolError::Lowering {
            span: file_span,
            assembler: target,
            message: "executable/object module must declare `@cpu`".into(),
        });
    }

    let backend = backend_for(target);
    let mut out = String::with_capacity(4096);
    backend.emit_doc_block(&mut out, &module.file_doc);
    emit_module_preamble(&mut out, module, target, fasm_mode)?;

    let mut sec_state = SectionState::new(fasm_mode);
    let mut local_frames: Vec<(String, u32, Vec<String>)> = Vec::new();
    lower_module_items(&mut out, module, &mut sec_state, &mut local_frames, backend)?;

    let frames_slice = ordered_win64_frames.unwrap_or(&local_frames);
    finalize_module_sections(&mut out, module, &mut sec_state, frames_slice, target);
    emit_module_trailer(&mut out, module, target);

    Ok(out)
}

fn lower_module_items(
    out: &mut String,
    module: &CanonicalModule,
    sec_state: &mut SectionState,
    win64_frames: &mut Vec<(String, u32, Vec<String>)>,
    backend: &dyn DialectBackend,
) -> Result<(), ToolError> {
    let target = backend.target();
    for item in &module.items {
        match item {
            TopItem::Include { path, .. } => backend.emit_include(out, path),
            TopItem::Section { kind, span } => {
                switch_module_section(out, sec_state, module, *kind, target, span)?;
            }
            TopItem::Global { symbol, .. } => {
                backend.emit_global(out, symbol, module, sec_state.fasm_mode);
            }
            TopItem::Extern { symbol, kind, .. } => {
                backend.emit_extern(out, module, symbol, kind, sec_state.fasm_mode);
            }
            TopItem::Const {
                doc,
                name,
                typed_expr,
                ..
            } => {
                backend.emit_doc_block(out, doc);
                backend.emit_const(out, name, typed_expr);
            }
            TopItem::Struc {
                doc,
                name,
                expected_size,
                fields,
                ..
            } => {
                backend.emit_doc_block(out, doc);
                backend.emit_struc(out, name, *expected_size, fields);
            }
            TopItem::Proc {
                doc,
                name,
                kind,
                body,
                span,
            } => {
                backend.emit_doc_block(out, doc);
                if let ProcKind::Win64Frame {
                    stack_alloc,
                    saved_regs,
                } = kind
                {
                    win64_frames.push((name.clone(), *stack_alloc, saved_regs.clone()));
                } else if matches!(
                    module.format,
                    BinaryFormat::ArmV4Pe | BinaryFormat::ArmV7Pe | BinaryFormat::Arm64Pe
                ) {
                    win64_frames.push((name.clone(), 0, Vec::new()));
                }
                let req = ProcEmitReq {
                    module,
                    name,
                    kind,
                    body,
                    active_seg_base: &sec_state.seg_base,
                    target,
                    span,
                };
                emit_proc_prologue(out, &req)?;
                for stmt in body {
                    emit_stmt(
                        out,
                        module,
                        Some(name),
                        Some(kind),
                        stmt,
                        &sec_state.seg_base,
                        backend,
                    )?;
                }
                emit_proc_epilogue(out, &req);
            }
            TopItem::Stmt(stmt) => {
                emit_stmt(out, module, None, None, stmt, &sec_state.seg_base, backend)?;
            }
        }
    }
    Ok(())
}

fn emit_stmt(
    out: &mut String,
    module: &CanonicalModule,
    proc_name: Option<&str>,
    proc_kind: Option<&ProcKind>,
    stmt: &Stmt,
    active_seg_base: &str,
    backend: &dyn DialectBackend,
) -> Result<(), ToolError> {
    match stmt {
        Stmt::Comment { text, .. } => {
            let _ = writeln!(out, "    {} {text}", backend.comment_prefix());
        }
        Stmt::LocalLabel { name, .. } => {
            backend.emit_local_label(out, proc_name, name);
        }
        Stmt::GlobalLabel { name, .. } => {
            backend.emit_global_label(out, name);
        }
        Stmt::Data {
            label,
            width,
            typed_items,
            ..
        } => {
            backend.emit_data(out, label.as_deref(), *width, typed_items, proc_name);
        }
        Stmt::Reserve {
            label,
            width,
            typed_count,
            ..
        } => {
            backend.emit_reserve(out, module, label, *width, typed_count);
        }
        Stmt::AlignZero { align_bytes, .. } => {
            backend.emit_align_zero(out, *align_bytes, active_seg_base);
        }
        Stmt::Win64EpilogRet { span } => {
            emit_win64_epilog_ret(out, proc_kind, span, backend.target())?;
        }
        Stmt::Instruction {
            mnemonic,
            typed_operands,
            arm_pseudo,
            ..
        } => {
            backend.emit_instruction(
                out,
                module,
                proc_name,
                mnemonic,
                typed_operands,
                arm_pseudo.as_ref(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_canonical;

    #[test]
    fn rejects_mismatched_cpu_format_and_epilog_outside_frame() -> Result<(), ToolError> {
        let no_cpu = parse_canonical("bad.asm", "@format com\nret\n")?;
        assert!(lower_module(&no_cpu, TargetAssembler::Nasm).is_err());

        let arm_on_nasm = parse_canonical("arm.asm", "@cpu arm64\n@format arm64_pe\n")?;
        assert!(lower_module(&arm_on_nasm, TargetAssembler::Nasm).is_err());

        let bad_epilog = parse_canonical(
            "ep.asm",
            "@cpu x64\n@format coff64\n@section text\n@proc p\n    @epilog_ret\n@endproc\n",
        )?;
        assert!(lower_module(&bad_epilog, TargetAssembler::Nasm).is_err());

        let bad_frame_isa = parse_canonical(
            "fr.asm",
            "@cpu 386\n@format coff32\n@section text\n@proc_frame p, 32\n    ret\n@endproc\n",
        )?;
        assert!(lower_module(&bad_frame_isa, TargetAssembler::Nasm).is_err());

        assert_eq!(
            rewrite_expr_tokens("0x1A + .lbl", Some("fn0"), TargetAssembler::Jwasm),
            "01Ah + fn0__lbl"
        );
        Ok(())
    }
}
