//! Parser for the canonical multi-ISA assembly source format.

use crate::ast::{
    ArmPseudoOp, BinaryFormat, CanonicalModule, DataWidth, DocBlock, Expr, ExprAtom, MemRef,
    Operand, ProcKind, PtrSize, SectionKind, SegmentOverride, Stmt, StrucField, TopItem,
};
use wincmd_diag::{CpuIsa, SourceSpan, ToolError};

struct ModuleBuildState {
    cpu: Option<CpuIsa>,
    format: BinaryFormat,
    entry: Option<String>,
    safeseh: Option<String>,
    pending_doc: DocBlock,
    items: Vec<TopItem>,
}

/// Parses canonical assembly source text into a [`CanonicalModule`].
///
/// # Errors
///
/// Returns [`ToolError::Syntax`] if directives, `@struc` blocks, `@proc` blocks,
/// or structure byte-size assertions are malformed.
pub fn parse_canonical(file_path: &str, source: &str) -> Result<CanonicalModule, ToolError> {
    let mut file_doc = DocBlock::default();
    let mut seen_non_doc = false;
    let mut st = ModuleBuildState {
        cpu: None,
        format: BinaryFormat::Include,
        entry: None,
        safeseh: None,
        pending_doc: DocBlock::default(),
        items: Vec::new(),
    };

    let lines: Vec<&str> = source.lines().collect();
    let mut idx = 0_usize;

    while idx < lines.len() {
        let line_no = idx + 1;
        let trimmed = lines[idx].trim();

        if trimmed.is_empty() {
            if !seen_non_doc && !st.pending_doc.is_empty() && file_doc.is_empty() {
                file_doc = core::mem::take(&mut st.pending_doc);
                seen_non_doc = true;
            }
            idx += 1;
            continue;
        }

        if let Some(doc_rest) = trimmed.strip_prefix(";;") {
            let doc_trimmed = doc_rest.trim();
            if !seen_non_doc
                && file_doc.is_empty()
                && st.pending_doc.get("file").is_some()
                && (doc_trimmed.starts_with("@const")
                    || doc_trimmed.starts_with("@struc")
                    || doc_trimmed.starts_with("@proc"))
            {
                file_doc = core::mem::take(&mut st.pending_doc);
                seen_non_doc = true;
            }
            parse_doc_line(doc_trimmed, &mut st.pending_doc);
            idx += 1;
            continue;
        }

        if !seen_non_doc {
            file_doc = core::mem::take(&mut st.pending_doc);
            seen_non_doc = true;
        }

        let span = SourceSpan::new(file_path, line_no, 1);

        if let Some(comment_text) = trimmed.strip_prefix(';') {
            st.items.push(TopItem::Stmt(Stmt::Comment {
                text: comment_text.trim().to_owned(),
                span,
            }));
            idx += 1;
            continue;
        }

        let clean = strip_inline_comment(trimmed);
        if let Some(rest) = clean.strip_prefix('@') {
            idx = parse_top_directive(file_path, &lines, idx, rest, span, &mut st)?;
        } else {
            st.items
                .push(TopItem::Stmt(parse_body_line(&clean, span, false, st.cpu)?));
            idx += 1;
        }
    }

    if !seen_non_doc && !st.pending_doc.is_empty() {
        file_doc = st.pending_doc;
    }

    Ok(CanonicalModule {
        file_path: file_path.to_owned(),
        file_doc,
        cpu: st.cpu,
        format: st.format,
        entry: st.entry,
        safeseh: st.safeseh,
        items: st.items,
    })
}

fn parse_top_directive(
    file_path: &str,
    lines: &[&str],
    idx: usize,
    rest: &str,
    span: SourceSpan,
    st: &mut ModuleBuildState,
) -> Result<usize, ToolError> {
    let (dir, arg_str) = split_first_word(rest);
    match dir {
        "cpu" => {
            st.cpu = Some(CpuIsa::parse(arg_str).ok_or_else(|| ToolError::Syntax {
                span,
                message: format!("unknown @cpu architecture `{arg_str}`"),
            })?);
            Ok(idx + 1)
        }
        "format" => {
            st.format = BinaryFormat::parse(arg_str).ok_or_else(|| ToolError::Syntax {
                span,
                message: format!("unknown @format `{arg_str}`"),
            })?;
            Ok(idx + 1)
        }
        "entry" => {
            st.entry = Some(require_symbol_arg(
                arg_str,
                "@entry requires a symbol name",
                span,
            )?);
            Ok(idx + 1)
        }
        "safeseh" => {
            st.safeseh = Some(require_symbol_arg(
                arg_str,
                "@safeseh requires a handler symbol name",
                span,
            )?);
            Ok(idx + 1)
        }
        "include" => {
            let path = unquote_path(arg_str).ok_or_else(|| ToolError::Syntax {
                span: span.clone(),
                message: "@include requires a quoted path".into(),
            })?;
            st.items.push(TopItem::Include { path, span });
            Ok(idx + 1)
        }
        "section" => {
            let kind = SectionKind::parse(arg_str).ok_or_else(|| ToolError::Syntax {
                span: span.clone(),
                message: format!("unknown @section `{arg_str}`"),
            })?;
            st.items.push(TopItem::Section { kind, span });
            Ok(idx + 1)
        }
        "global" => {
            let symbol =
                require_symbol_arg(arg_str, "@global requires a symbol name", span.clone())?;
            st.items.push(TopItem::Global { symbol, span });
            Ok(idx + 1)
        }
        "extern" => {
            let parts = split_operands(arg_str);
            if parts.len() != 2 {
                return Err(ToolError::Syntax {
                    span,
                    message: "@extern requires `<symbol>, <proc|dword|qword>`".into(),
                });
            }
            st.items.push(TopItem::Extern {
                symbol: parts[0].clone(),
                kind: parts[1].to_ascii_lowercase(),
                span,
            });
            Ok(idx + 1)
        }
        "const" => parse_const_directive(arg_str, span, st).map(|()| idx + 1),
        "struc" => {
            let doc = core::mem::take(&mut st.pending_doc);
            let (struc_item, next_idx) =
                parse_struc_block(file_path, lines, idx, arg_str, doc, span)?;
            st.items.push(struc_item);
            Ok(next_idx)
        }
        "proc" | "proc_far" | "proc_frame" => {
            let (proc_item, next_idx) =
                parse_proc_block(file_path, lines, idx, dir, arg_str, span, st)?;
            st.items.push(proc_item);
            Ok(next_idx)
        }
        _ => {
            st.items
                .push(TopItem::Stmt(parse_directive_stmt(dir, arg_str, span)?));
            Ok(idx + 1)
        }
    }
}

fn require_symbol_arg(arg_str: &str, msg: &str, span: SourceSpan) -> Result<String, ToolError> {
    if arg_str.is_empty() {
        return Err(ToolError::Syntax {
            span,
            message: msg.into(),
        });
    }
    Ok(arg_str.to_owned())
}

fn parse_const_directive(
    arg_str: &str,
    span: SourceSpan,
    st: &mut ModuleBuildState,
) -> Result<(), ToolError> {
    let Some((lhs, rhs)) = arg_str.split_once('=') else {
        return Err(ToolError::Syntax {
            span,
            message: "@const requires `NAME = EXPR`".into(),
        });
    };
    let name = lhs.trim();
    let expr = rhs.trim();
    if name.is_empty() || expr.is_empty() {
        return Err(ToolError::Syntax {
            span,
            message: "@const requires non-empty name and expression".into(),
        });
    }
    st.items.push(TopItem::Const {
        doc: core::mem::take(&mut st.pending_doc),
        name: name.to_owned(),
        expr: expr.to_owned(),
        typed_expr: parse_expr(expr),
        span,
    });
    Ok(())
}

fn parse_doc_line(doc_rest: &str, block: &mut DocBlock) {
    if let Some(tagged) = doc_rest.strip_prefix('@') {
        let (tag, val) = split_first_word(tagged);
        block.tags.push((tag.to_ascii_lowercase(), val.to_owned()));
    } else if let Some((_, last_val)) = block.tags.last_mut()
        && !doc_rest.is_empty()
    {
        last_val.push(' ');
        last_val.push_str(doc_rest);
    }
}

fn parse_struc_block(
    file_path: &str,
    lines: &[&str],
    start_idx: usize,
    header_args: &str,
    doc: DocBlock,
    header_span: SourceSpan,
) -> Result<(TopItem, usize), ToolError> {
    let args = split_operands(header_args);
    if args.len() != 2 {
        return Err(ToolError::Syntax {
            span: header_span,
            message: "@struc requires `<NAME>, <EXPECTED_BYTE_SIZE>`".into(),
        });
    }
    let name = args[0].clone();
    let expected_size = parse_usize_literal(&args[1], &header_span)?;

    let mut fields = Vec::new();
    let mut computed_size = 0_usize;
    let mut idx = start_idx + 1;

    while idx < lines.len() {
        let span = SourceSpan::new(file_path, idx + 1, 1);
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            idx += 1;
            continue;
        }
        let clean = strip_inline_comment(trimmed);
        if clean == "@endstruc" {
            if computed_size != expected_size {
                return Err(ToolError::Syntax {
                    span: header_span,
                    message: format!(
                        "STRUC `{name}` fields sum to {computed_size} bytes, expected {expected_size} bytes"
                    ),
                });
            }
            return Ok((
                TopItem::Struc {
                    doc,
                    name,
                    expected_size,
                    fields,
                    span: header_span,
                },
                idx + 1,
            ));
        }

        let Some(field_rest) = clean.strip_prefix("@field") else {
            return Err(ToolError::Syntax {
                span,
                message:
                    "expected `@field <name>, <byte|word|dword|qword>, <count>` or `@endstruc`"
                        .into(),
            });
        };
        let fargs = split_operands(field_rest.trim());
        if fargs.len() != 3 {
            return Err(ToolError::Syntax {
                span,
                message: "@field requires `<name>, <width>, <count>`".into(),
            });
        }
        let width = DataWidth::parse(&fargs[1]).ok_or_else(|| ToolError::Syntax {
            span: span.clone(),
            message: format!("invalid @field width `{}`", fargs[1]),
        })?;
        let count = parse_usize_literal(&fargs[2], &span)?;
        if count == 0 {
            return Err(ToolError::Syntax {
                span,
                message: "@field count must be >= 1".into(),
            });
        }
        computed_size += width.byte_size() * count;
        fields.push(StrucField {
            name: fargs[0].clone(),
            width,
            count,
            span,
        });
        idx += 1;
    }

    Err(ToolError::Syntax {
        span: header_span,
        message: format!("unclosed @struc `{name}` (missing @endstruc)"),
    })
}

fn parse_proc_block(
    file_path: &str,
    lines: &[&str],
    start_idx: usize,
    dir: &str,
    header_args: &str,
    header_span: SourceSpan,
    st: &mut ModuleBuildState,
) -> Result<(TopItem, usize), ToolError> {
    let doc = core::mem::take(&mut st.pending_doc);
    let cpu = st.cpu;
    let args = split_operands(header_args);
    if args.is_empty() || args[0].is_empty() {
        return Err(ToolError::Syntax {
            span: header_span,
            message: format!("@{dir} requires a procedure name"),
        });
    }
    let name = args[0].clone();
    let kind = parse_proc_kind(dir, &name, &args, &header_span)?;

    let mut body = Vec::new();
    let mut idx = start_idx + 1;
    while idx < lines.len() {
        let span = SourceSpan::new(file_path, idx + 1, 1);
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }
        if let Some(comment_text) = trimmed.strip_prefix(';') {
            body.push(Stmt::Comment {
                text: comment_text.trim().to_owned(),
                span,
            });
            idx += 1;
            continue;
        }
        let clean = strip_inline_comment(trimmed);
        if clean == "@endproc" {
            return Ok((
                TopItem::Proc {
                    doc,
                    name,
                    kind,
                    body,
                    span: header_span,
                },
                idx + 1,
            ));
        }
        if let Some(rest) = clean.strip_prefix('@') {
            let (sdir, sargs) = split_first_word(rest);
            body.push(parse_directive_stmt(sdir, sargs, span)?);
        } else {
            body.push(parse_body_line(&clean, span, true, cpu)?);
        }
        idx += 1;
    }

    Err(ToolError::Syntax {
        span: header_span,
        message: format!("unclosed @{dir} `{name}` (missing @endproc)"),
    })
}

fn parse_proc_kind(
    dir: &str,
    name: &str,
    args: &[String],
    header_span: &SourceSpan,
) -> Result<ProcKind, ToolError> {
    match dir {
        "proc" => Ok(ProcKind::Near),
        "proc_far" => Ok(ProcKind::Far),
        _ => {
            if args.len() < 2 {
                return Err(ToolError::Syntax {
                    span: header_span.clone(),
                    message: "@proc_frame requires `<name>, <stack_alloc>[, <reg>...]`".into(),
                });
            }
            let alloc_usize = parse_usize_literal(&args[1], header_span)?;
            let stack_alloc = u32::try_from(alloc_usize).map_err(|_| ToolError::Syntax {
                span: header_span.clone(),
                message: "stack_alloc exceeds u32".into(),
            })?;
            if stack_alloc % 8 != 0 {
                return Err(ToolError::Syntax {
                    span: header_span.clone(),
                    message: format!(
                        "@proc_frame `{name}` stack_alloc ({stack_alloc}) must be a multiple of 8"
                    ),
                });
            }
            let saved_regs = args[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
            Ok(ProcKind::Win64Frame {
                stack_alloc,
                saved_regs,
            })
        }
    }
}

fn parse_directive_stmt(dir: &str, arg_str: &str, span: SourceSpan) -> Result<Stmt, ToolError> {
    match dir {
        "align16_zero" => Ok(Stmt::AlignZero {
            align_bytes: 16,
            span,
        }),
        "align" => {
            let n = parse_usize_literal(arg_str, &span)?;
            if !n.is_power_of_two() {
                return Err(ToolError::Syntax {
                    span,
                    message: format!("@align value {n} must be a power of two"),
                });
            }
            Ok(Stmt::AlignZero {
                align_bytes: n,
                span,
            })
        }
        "epilog_ret" => Ok(Stmt::Win64EpilogRet { span }),
        "data" => {
            let (w_tok, rest) = split_first_word(arg_str);
            let width = DataWidth::parse(w_tok).ok_or_else(|| ToolError::Syntax {
                span: span.clone(),
                message: format!("invalid @data width `{w_tok}`"),
            })?;
            let Some((lbl_raw, items_raw)) = split_first_comma(rest) else {
                return Err(ToolError::Syntax {
                    span,
                    message: "@data requires `<width> <label|->, <items...>`".into(),
                });
            };
            let lbl_trim = lbl_raw.trim();
            let items_trim = items_raw.trim();
            if lbl_trim.is_empty() || items_trim.is_empty() {
                return Err(ToolError::Syntax {
                    span,
                    message: "@data label and items must be non-empty".into(),
                });
            }
            let label = if lbl_trim == "-" {
                None
            } else {
                Some(lbl_trim.to_owned())
            };
            Ok(Stmt::Data {
                label,
                width,
                items: items_trim.to_owned(),
                typed_items: parse_expr(items_trim),
                span,
            })
        }
        "res" => {
            let (w_tok, rest) = split_first_word(arg_str);
            let width = DataWidth::parse(w_tok).ok_or_else(|| ToolError::Syntax {
                span: span.clone(),
                message: format!("invalid @res width `{w_tok}`"),
            })?;
            let parts = split_operands(rest);
            if parts.len() != 2 {
                return Err(ToolError::Syntax {
                    span,
                    message: "@res requires `<width> <label>, <count_expr>`".into(),
                });
            }
            Ok(Stmt::Reserve {
                label: parts[0].clone(),
                width,
                count_expr: parts[1].clone(),
                typed_count: parse_expr(&parts[1]),
                span,
            })
        }
        _ => Err(ToolError::Syntax {
            span,
            message: format!("unknown canonical directive `@{dir}`"),
        }),
    }
}

fn parse_body_line(
    clean: &str,
    span: SourceSpan,
    in_proc: bool,
    cpu: Option<CpuIsa>,
) -> Result<Stmt, ToolError> {
    if let Some(lbl) = clean.strip_suffix(':') {
        let lbl = lbl.trim();
        if let Some(local) = lbl.strip_prefix('.') {
            if !in_proc || local.is_empty() {
                return Err(ToolError::Syntax {
                    span,
                    message: format!("invalid local label `{clean}` outside @proc"),
                });
            }
            return Ok(Stmt::LocalLabel {
                name: local.to_owned(),
                span,
            });
        }
        if lbl.is_empty() || lbl.contains(char::is_whitespace) {
            return Err(ToolError::Syntax {
                span,
                message: format!("invalid label `{clean}`"),
            });
        }
        return Ok(Stmt::GlobalLabel {
            name: lbl.to_owned(),
            span,
        });
    }

    let (first, rest) = split_first_word(clean);
    let lower_first = first.to_ascii_lowercase();
    let (mnemonic, op_str) = if matches!(
        lower_first.as_str(),
        "rep" | "repe" | "repz" | "repne" | "repnz" | "lock"
    ) && !rest.is_empty()
    {
        let (second, rest2) = split_first_word(rest);
        (
            format!("{lower_first} {}", second.to_ascii_lowercase()),
            rest2,
        )
    } else {
        (lower_first, rest)
    };

    let operands = if op_str.is_empty() {
        Vec::new()
    } else {
        split_operands(op_str)
    };
    let typed_operands = operands.iter().map(|raw| parse_operand(raw)).collect();
    let arm_pseudo = classify_arm_pseudo(cpu, &mnemonic, &operands);

    Ok(Stmt::Instruction {
        mnemonic,
        operands,
        typed_operands,
        arm_pseudo,
        span,
    })
}

/// Parses a canonical expression string into a structured [`Expr`].
#[must_use]
pub fn parse_expr(input: &str) -> Expr {
    let chars: Vec<char> = input.chars().collect();
    let mut atoms = Vec::new();
    let mut punct_buf = String::new();
    let mut i = 0_usize;

    let flush_punct = |buf: &mut String, out: &mut Vec<ExprAtom>| {
        if !buf.is_empty() {
            out.push(ExprAtom::Punct(core::mem::take(buf)));
        }
    };

    while i < chars.len() {
        if let Some((atom, next_i)) = scan_special_expr_atom(&chars, i) {
            flush_punct(&mut punct_buf, &mut atoms);
            atoms.push(atom);
            i = next_i;
            continue;
        }
        let ch = chars[i];
        if ch.is_ascii_alphanumeric() || ch == '_' {
            flush_punct(&mut punct_buf, &mut atoms);
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            atoms.push(ExprAtom::Word(chars[i..j].iter().collect()));
            i = j;
        } else {
            punct_buf.push(ch);
            i += 1;
        }
    }

    flush_punct(&mut punct_buf, &mut atoms);
    Expr { atoms }
}

fn scan_special_expr_atom(chars: &[char], i: usize) -> Option<(ExprAtom, usize)> {
    let ch = chars[i];
    if ch == SQUOTE || ch == '"' {
        let mut lit = String::from(ch);
        let mut j = i + 1;
        while j < chars.len() {
            lit.push(chars[j]);
            if chars[j] == ch {
                j += 1;
                break;
            }
            j += 1;
        }
        return Some((ExprAtom::Quoted(lit), j));
    }

    if ch == '0'
        && i + 2 < chars.len()
        && (chars[i + 1] == 'x' || chars[i + 1] == 'X')
        && chars[i + 2].is_ascii_hexdigit()
        && !(i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_'))
    {
        let upper_x = chars[i + 1] == 'X';
        let mut j = i + 2;
        while j < chars.len() && chars[j].is_ascii_hexdigit() {
            j += 1;
        }
        return Some((
            ExprAtom::HexLit {
                upper_x,
                digits: chars[(i + 2)..j].iter().collect(),
            },
            j,
        ));
    }

    if ch == '.'
        && i + 1 < chars.len()
        && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
    {
        let prev_is_ident = i > 0
            && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_' || chars[i - 1] == '$');
        if prev_is_ident {
            return Some((ExprAtom::MemberDot, i + 1));
        }
        let mut j = i + 1;
        while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
            j += 1;
        }
        return Some((ExprAtom::LocalLabel(chars[(i + 1)..j].iter().collect()), j));
    }

    if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '$' {
        return Some((ExprAtom::SegBase, i + 2));
    }

    if ch == '$' {
        let prev_ident = i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_');
        let next_ident =
            i + 1 < chars.len() && (chars[i + 1].is_ascii_alphanumeric() || chars[i + 1] == '_');
        if !prev_ident && !next_ident {
            return Some((ExprAtom::CurrentPc, i + 1));
        }
    }
    None
}

/// Parses a bracketed memory reference (`[...]`, `[rel sym]`, `[cs:off]`, `[sp, #-16]!`).
#[must_use]
pub fn parse_mem_ref(raw: &str, size: Option<PtrSize>) -> Option<MemRef> {
    let t = raw.trim();
    let (inner_raw, pre_index_wb) =
        if let Some(s) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (s, false)
        } else {
            let s = t.strip_prefix('[').and_then(|s| s.strip_suffix("]!"))?;
            (s, true)
        };

    let inner = inner_raw.trim();
    if let Some(rel_sym) = inner.strip_prefix("rel ") {
        return Some(MemRef {
            size,
            seg: None,
            rip_rel: true,
            addr: parse_expr(rel_sym.trim()),
            pre_index_wb,
        });
    }

    if let Some((seg, after_seg)) = SegmentOverride::parse_prefix(inner) {
        return Some(MemRef {
            size,
            seg: Some(seg),
            rip_rel: false,
            addr: parse_expr(after_seg),
            pre_index_wb,
        });
    }

    Some(MemRef {
        size,
        seg: None,
        rip_rel: false,
        addr: parse_expr(inner),
        pre_index_wb,
    })
}

/// Parses a single canonical operand string into a structured [`Operand`].
#[must_use]
pub fn parse_operand(raw: &str) -> Operand {
    let t = raw.trim();

    if let Some(inner) = t.strip_prefix("addr(").and_then(|s| s.strip_suffix(')')) {
        return Operand::AddrOf(parse_expr(inner.trim()));
    }

    if t.len() > 6 && t.get(..6).is_some_and(|h| h.eq_ignore_ascii_case("short ")) {
        return Operand::ShortTarget(parse_expr(t[6..].trim()));
    }

    if t.len() > 4 && t.get(..4).is_some_and(|h| h.eq_ignore_ascii_case("far ")) {
        let rest = t[4..].trim();
        return parse_mem_ref(rest, None)
            .map_or_else(|| Operand::FarExpr(parse_expr(rest)), Operand::FarMem);
    }

    if let Some((sz, rest)) = PtrSize::parse_prefix(t) {
        return parse_mem_ref(rest, Some(sz)).map_or_else(
            || Operand::SizedExpr {
                size: sz,
                expr: parse_expr(rest),
            },
            Operand::Mem,
        );
    }

    if let Some(mem) = parse_mem_ref(t, None) {
        return Operand::Mem(mem);
    }

    if let Some(imm) = t.strip_prefix('#') {
        return Operand::ImmHash(parse_expr(imm));
    }

    if let Some(list) = t.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return Operand::BraceList(parse_expr(list));
    }

    Operand::Expr(parse_expr(t))
}

/// Classifies `ARMv4` / `ARMv7` Thumb-2 / `ARM64` canonical pseudo-instructions into [`ArmPseudoOp`].
#[must_use]
pub fn classify_arm_pseudo(
    cpu: Option<CpuIsa>,
    mnemonic: &str,
    operands: &[String],
) -> Option<ArmPseudoOp> {
    if let Some(isa) = cpu
        && isa.is_x86()
    {
        return None;
    }
    let m = mnemonic.to_ascii_lowercase();
    match (m.as_str(), operands) {
        ("uxtw", [rd, rn]) if matches!(cpu, Some(CpuIsa::Arm64) | None) => {
            Some(ArmPseudoOp::Uxtw {
                rd: rd.trim().to_owned(),
                rn: rn.trim().to_owned(),
            })
        }
        ("adr_sym", [rd, sym]) => Some(ArmPseudoOp::AdrSym {
            rd: rd.trim().to_owned(),
            sym: parse_expr(sym.trim()),
        }),
        ("mov_imm32", [rd, imm]) => {
            let raw_imm = imm.trim().trim_start_matches('#').trim();
            Some(ArmPseudoOp::MovImm32 {
                rd: rd.trim().to_owned(),
                imm: parse_expr(raw_imm),
            })
        }
        ("ldr_sym32", [rt, sym]) => Some(ArmPseudoOp::LdrSym32 {
            rt: rt.trim().to_owned(),
            sym: parse_expr(sym.trim()),
        }),
        ("str_sym32", [rt, tmp, sym]) => Some(ArmPseudoOp::StrSym32 {
            rt: rt.trim().to_owned(),
            tmp: tmp.trim().to_owned(),
            sym: parse_expr(sym.trim()),
        }),
        ("call_iat", [sym]) => Some(ArmPseudoOp::CallIat {
            sym: parse_expr(sym.trim()),
        }),
        ("pac_prolog", []) => Some(ArmPseudoOp::PacProlog),
        ("pac_epilog", []) => Some(ArmPseudoOp::PacEpilog),
        ("bti_c", []) => Some(ArmPseudoOp::BtiLanding),
        _ => None,
    }
}

/// Single-quote ASCII codepoint (`'`).
const SQUOTE: char = 39 as char;

/// Strips a trailing `;` comment while respecting single- and double-quoted string literals.
#[must_use]
pub fn strip_inline_comment(line: &str) -> String {
    let mut in_single = false;
    let mut in_double = false;
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        if ch == SQUOTE && !in_double {
            in_single = !in_single;
            out.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
        } else if ch == ';' && !in_single && !in_double {
            break;
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Splits `s` into `(first_whitespace_delimited_token, trimmed_remainder)`.
#[must_use]
pub fn split_first_word(s: &str) -> (&str, &str) {
    let s = s.trim();
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            return (&s[..idx], s[idx..].trim());
        }
    }
    (s, "")
}

/// Splits `s` at the first top-level comma outside quotes and parentheses.
#[must_use]
pub fn split_first_comma(s: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0_i32;
    for (idx, ch) in s.char_indices() {
        if ch == SQUOTE && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if matches!(ch, '(' | '[' | '{') && !in_single && !in_double {
            depth += 1;
        } else if matches!(ch, ')' | ']' | '}') && !in_single && !in_double {
            depth -= 1;
        } else if ch == ',' && !in_single && !in_double && depth == 0 {
            return Some((&s[..idx], &s[idx + 1..]));
        }
    }
    None
}

/// Splits a comma-separated operand list respecting quotes, brackets, braces, and parentheses.
#[must_use]
pub fn split_operands(s: &str) -> Vec<String> {
    let s = s.trim();
    if s.is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0_i32;

    for ch in s.chars() {
        if ch == SQUOTE && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if matches!(ch, '(' | '[' | '{') && !in_single && !in_double {
            depth += 1;
            cur.push(ch);
        } else if matches!(ch, ')' | ']' | '}') && !in_single && !in_double {
            depth -= 1;
            cur.push(ch);
        } else if ch == ',' && !in_single && !in_double && depth == 0 {
            items.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    items.push(cur.trim().to_owned());
    items
}

fn unquote_path(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with(SQUOTE) && t.ends_with(SQUOTE)))
    {
        let inner = &t[1..t.len() - 1];
        if !inner.is_empty() {
            return Some(inner.to_owned());
        }
    }
    None
}

fn parse_usize_literal(raw: &str, span: &SourceSpan) -> Result<usize, ToolError> {
    let t = raw.trim();
    let parsed = match t.as_bytes() {
        [b'0', b'x' | b'X', ..] => usize::from_str_radix(&t[2..], 16),
        _ => t.parse::<usize>(),
    };
    let Ok(val) = parsed else {
        return Err(ToolError::Syntax {
            span: span.clone(),
            message: format!("invalid integer literal `{t}`"),
        });
    };
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_operand_mem_and_expr_variants() {
        assert!(matches!(parse_operand("addr(szHello)"), Operand::AddrOf(_)));
        assert!(matches!(
            parse_operand("short .done"),
            Operand::ShortTarget(_)
        ));
        assert!(matches!(
            parse_operand("far [cs:IMP_FOO]"),
            Operand::FarMem(MemRef {
                seg: Some(SegmentOverride::Cs),
                ..
            })
        ));
        assert!(matches!(
            parse_operand("far target_lbl"),
            Operand::FarExpr(_)
        ));
        assert!(matches!(
            parse_operand("word [es:di + 0x10]"),
            Operand::Mem(MemRef {
                size: Some(PtrSize::Word),
                seg: Some(SegmentOverride::Es),
                rip_rel: false,
                pre_index_wb: false,
                ..
            })
        ));
        assert!(matches!(
            parse_operand("dword sym_val"),
            Operand::SizedExpr {
                size: PtrSize::Dword,
                ..
            }
        ));
        assert!(matches!(
            parse_operand("[rel g_table]"),
            Operand::Mem(MemRef {
                rip_rel: true,
                pre_index_wb: false,
                ..
            })
        ));
        assert!(matches!(
            parse_operand("[sp, #-16]!"),
            Operand::Mem(MemRef {
                pre_index_wb: true,
                ..
            })
        ));
        assert!(matches!(parse_operand("#0x20"), Operand::ImmHash(_)));
        assert!(matches!(
            parse_operand("{r4, r5, lr}"),
            Operand::BraceList(_)
        ));
        assert!(matches!(
            parse_operand(r#"($ - $$) + 'a;b' + "c,d" + PSP.seg + .loc + $id + a$b"#),
            Operand::Expr(_)
        ));
        assert_eq!(
            split_first_comma(r#"'a,b', "c,d", [e, f]"#),
            Some((r"'a,b'", r#" "c,d", [e, f]"#))
        );
        assert_eq!(
            split_first_comma(r#""a,b", (c, d)"#),
            Some((r#""a,b""#, r" (c, d)"))
        );
        assert_eq!(
            split_first_comma("[a, (b, {c, d})], tail"),
            Some(("[a, (b, {c, d})]", " tail"))
        );
        assert_eq!(split_first_comma("no_comma_here"), None);
    }

    #[test]
    fn classifies_arm_pseudo_variants() {
        assert_eq!(
            classify_arm_pseudo(
                Some(CpuIsa::X86_8086),
                "adr_sym",
                &["ax".into(), "x".into()]
            ),
            None
        );
        assert!(matches!(
            classify_arm_pseudo(Some(CpuIsa::Arm64), "uxtw", &["x0".into(), "w1".into()]),
            Some(ArmPseudoOp::Uxtw { .. })
        ));
        assert!(matches!(
            classify_arm_pseudo(Some(CpuIsa::ArmV7), "adr_sym", &["r0".into(), "sym".into()]),
            Some(ArmPseudoOp::AdrSym { .. })
        ));
        assert!(matches!(
            classify_arm_pseudo(
                Some(CpuIsa::ArmV4),
                "mov_imm32",
                &["r1".into(), "#0x1234".into()]
            ),
            Some(ArmPseudoOp::MovImm32 { .. })
        ));
        assert!(matches!(
            classify_arm_pseudo(
                Some(CpuIsa::ArmV7),
                "ldr_sym32",
                &["r0".into(), "g_x".into()]
            ),
            Some(ArmPseudoOp::LdrSym32 { .. })
        ));
        assert!(matches!(
            classify_arm_pseudo(
                Some(CpuIsa::Arm64),
                "str_sym32",
                &["w0".into(), "x9".into(), "g_x".into()]
            ),
            Some(ArmPseudoOp::StrSym32 { .. })
        ));
        assert!(matches!(
            classify_arm_pseudo(
                Some(CpuIsa::Arm64),
                "call_iat",
                &["__imp_ExitProcess".into()]
            ),
            Some(ArmPseudoOp::CallIat { .. })
        ));
        assert_eq!(
            classify_arm_pseudo(Some(CpuIsa::Arm64), "pac_prolog", &[]),
            Some(ArmPseudoOp::PacProlog)
        );
        assert_eq!(
            classify_arm_pseudo(Some(CpuIsa::Arm64), "pac_epilog", &[]),
            Some(ArmPseudoOp::PacEpilog)
        );
        assert_eq!(
            classify_arm_pseudo(Some(CpuIsa::Arm64), "bti_c", &[]),
            Some(ArmPseudoOp::BtiLanding)
        );
        assert_eq!(
            classify_arm_pseudo(Some(CpuIsa::Arm64), "add", &["x0".into(), "x1".into()]),
            None
        );
    }

    #[test]
    fn parser_rejects_malformed_directives_cleanly() {
        for bad in [
            "@cpu bogus",
            "@format bogus",
            "@entry",
            "@safeseh",
            "@include unquoted.inc",
            "@section unknown",
            "@global",
            "@extern only_one",
            "@const NO_EQUALS",
            "@const = 1",
            "@const X =",
            "@struc ONLY_ONE",
            "@struc S, 4
@field a, byte, 2
@endstruc",
            "@struc S, 2
bad_line
@endstruc",
            "@struc S, 2
@field a, byte
@endstruc",
            "@struc S, 2
@field a, bogus, 1
@endstruc",
            "@struc S, 2
@field a, byte, 0
@endstruc",
            "@struc S, 2
@field a, byte, 2",
            "@proc
@endproc",
            "@proc_frame p
@endproc",
            "@proc_frame p, 99999999999999
@endproc",
            "@proc_frame p, 12
@endproc",
            "@proc unclosed
ret",
            "@align 3",
            "@data bad lbl, 1",
            "@data db lbl_no_comma",
            "@data db , 1",
            "@res bad lbl, 1",
            "@res byte only_lbl",
            "@unknown_dir",
            ".orphan_local:",
            "bad label:",
            "@align not_a_num",
        ] {
            assert!(
                parse_canonical("bad.asm", bad).is_err(),
                "expected error for: {bad}"
            );
        }

        let adj = parse_canonical(
            "adj.inc",
            ";; @file adj.inc\n;; @const K\n@const K = 1\n@struc S, 0X02\n\n; comment\n@field f, word, 1\n@endstruc\n@align 0x04\n@proc p_cmt\n\n    ; inner comment\n    ret\n@endproc\n",
        );
        assert!(adj.is_ok());
        let doc_only = parse_canonical(
            "doc.inc",
            ";; @file doc.inc\n;; @desc header line 1\n;;\n;; continuation line 2",
        );
        assert!(doc_only.is_ok());
    }
}
