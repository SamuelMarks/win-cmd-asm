//! Canonical multi-ISA assembly Abstract Syntax Tree (`AST`) definitions.

use wincmd_diag::{CpuIsa, SourceSpan};

/// Structured documentation metadata extracted from contiguous `;; @tag value` comments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DocBlock {
    /// Ordered `(tag, value)` pairs (e.g. `("proc", "arena_alloc")`).
    pub tags: Vec<(String, String)>,
}

impl DocBlock {
    /// Returns the first value associated with `tag` (without leading `@`), if present.
    #[must_use]
    pub fn get(&self, tag: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(tag))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if no `@tag` entries were recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }
}

/// Target executable or object file layout declared via `@format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinaryFormat {
    /// Shared include header (`@format inc`).
    Include,
    /// Single-segment flat MS-DOS `.COM` (`ORG 0x0100`).
    Com,
    /// Authentic 3-part `COMMAND.COM` `.COM` (`RESIDENT` `0x0100`, `TRANSIENT` `0x0000`, `INIT` `0x0000`).
    Com3Part,
    /// Flat binary starting at `ORG 0x0000` (used for direct `NE` / `.PIF` / `.MSG` images).
    Bin16,
    /// Relocatable 16-bit MS-DOS `'MZ'` `.EXE` / `OMF` 16-bit object (`@format mz16`).
    Mz16,
    /// 32-bit `IA-32` MS COFF / `PE32` (`Subsystem 3.10`).
    Coff32,
    /// 64-bit `x86-64` MS COFF / `PE32+` (`Subsystem 5.02`).
    Coff64,
    /// 32-bit `ARMv4` `PE32` (`0x01C0` / COFF).
    ArmV4Pe,
    /// 32-bit `ARMv7-A` Thumb-2 `PE32` (`0x01C4` `ARMNT` / COFF).
    ArmV7Pe,
    /// 64-bit `ARM64` `PE32+` (`0xAA64`, `Subsystem 10.0` / COFF).
    Arm64Pe,
}

impl BinaryFormat {
    /// Parses a `@format` token into [`BinaryFormat`].
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "inc" | "include" => Some(Self::Include),
            "com" => Some(Self::Com),
            "com3part" => Some(Self::Com3Part),
            "bin16" | "ne16" => Some(Self::Bin16),
            "mz16" | "mz" => Some(Self::Mz16),
            "coff32" | "pe32" => Some(Self::Coff32),
            "coff64" | "pe64" => Some(Self::Coff64),
            "armv4_pe" | "armv4" => Some(Self::ArmV4Pe),
            "armv7_pe" | "armv7" => Some(Self::ArmV7Pe),
            "arm64_pe" | "arm64" => Some(Self::Arm64Pe),
            _ => None,
        }
    }
}

/// Logical binary section declared via `@section`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    /// Low-memory resident DOS shell core (`ORG 0x0100`).
    Resident,
    /// High-memory relocatable DOS transient shell (`vstart = 0x0000`).
    Transient,
    /// Discardable DOS startup initializer (`vstart = 0x0000`).
    Init,
    /// Standard executable code section (`.text`).
    Text,
    /// Read-only constant data section (`.rdata`).
    Rdata,
    /// Initialized read-write data section (`.data`).
    Data,
    /// Zero-initialized BSS section (`.bss`).
    Bss,
}

impl SectionKind {
    /// Parses a `@section` name into [`SectionKind`].
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "resident" => Some(Self::Resident),
            "transient" => Some(Self::Transient),
            "init" => Some(Self::Init),
            "text" | ".text" | "code" => Some(Self::Text),
            "rdata" | ".rdata" | "rodata" => Some(Self::Rdata),
            "data" | ".data" => Some(Self::Data),
            "bss" | ".bss" => Some(Self::Bss),
            _ => None,
        }
    }
}

/// Scalar element width for `@field`, `@data`, and `@res`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataWidth {
    /// 8-bit byte (`1` byte).
    Byte,
    /// 16-bit word (`2` bytes).
    Word,
    /// 32-bit doubleword (`4` bytes).
    Dword,
    /// 64-bit quadword (`8` bytes).
    Qword,
}

impl DataWidth {
    /// Parses `byte`/`db`, `word`/`dw`, `dword`/`dd`, or `qword`/`dq` into [`DataWidth`].
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "byte" | "db" => Some(Self::Byte),
            "word" | "dw" => Some(Self::Word),
            "dword" | "dd" => Some(Self::Dword),
            "qword" | "dq" => Some(Self::Qword),
            _ => None,
        }
    }

    /// Size of one element in bytes.
    #[must_use]
    pub const fn byte_size(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Dword => 4,
            Self::Qword => 8,
        }
    }
}

/// Explicit x86 segment register override (`cs:`, `ds:`, `es:`, `ss:`, `fs:`, `gs:`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SegmentOverride {
    /// Code segment (`cs:`).
    Cs,
    /// Data segment (`ds:`).
    Ds,
    /// Extra segment (`es:`).
    Es,
    /// Stack segment (`ss:`).
    Ss,
    /// FS thread/TIB segment (`fs:`).
    Fs,
    /// GS TEB/kernel segment (`gs:`).
    Gs,
}

impl SegmentOverride {
    /// Parses a leading `<seg>:` prefix (requiring non-empty remainder) from `s`.
    #[must_use]
    pub fn parse_prefix(s: &str) -> Option<(Self, &str)> {
        const TABLE: &[(&str, SegmentOverride)] = &[
            ("cs:", SegmentOverride::Cs),
            ("ds:", SegmentOverride::Ds),
            ("es:", SegmentOverride::Es),
            ("ss:", SegmentOverride::Ss),
            ("fs:", SegmentOverride::Fs),
            ("gs:", SegmentOverride::Gs),
        ];
        for (pfx, seg) in TABLE {
            if s.len() > pfx.len()
                && s.get(..pfx.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(pfx))
            {
                return Some((*seg, s[pfx.len()..].trim()));
            }
        }
        None
    }

    /// Returns the canonical lowercase prefix including trailing colon (e.g. `"cs:"`).
    #[must_use]
    pub const fn as_prefix(self) -> &'static str {
        match self {
            Self::Cs => "cs:",
            Self::Ds => "ds:",
            Self::Es => "es:",
            Self::Ss => "ss:",
            Self::Fs => "fs:",
            Self::Gs => "gs:",
        }
    }
}

/// Explicit memory pointer width qualifier (`byte`, `word`, `dword`, `qword`, `fword`, `tbyte`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PtrSize {
    /// 8-bit memory operand (`byte` / `BYTE PTR`).
    Byte,
    /// 16-bit memory operand (`word` / `WORD PTR`).
    Word,
    /// 32-bit memory operand (`dword` / `DWORD PTR`).
    Dword,
    /// 64-bit memory operand (`qword` / `QWORD PTR`).
    Qword,
    /// 48-bit far pointer (`fword` / `FWORD PTR`).
    Fword,
    /// 80-bit extended operand (`tbyte` / `TBYTE PTR`).
    Tbyte,
}

impl PtrSize {
    /// Parses a leading `<width> ` qualifier from `s`, returning `(PtrSize, trimmed_rest)`.
    #[must_use]
    pub fn parse_prefix(s: &str) -> Option<(Self, &str)> {
        const TABLE: &[(&str, PtrSize)] = &[
            ("byte ", PtrSize::Byte),
            ("word ", PtrSize::Word),
            ("dword ", PtrSize::Dword),
            ("qword ", PtrSize::Qword),
            ("fword ", PtrSize::Fword),
            ("tbyte ", PtrSize::Tbyte),
        ];
        for (pfx, sz) in TABLE {
            if s.len() > pfx.len()
                && s.get(..pfx.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(pfx))
            {
                return Some((*sz, s[pfx.len()..].trim()));
            }
        }
        None
    }

    /// Canonical lowercase width keyword (`"byte"`, `"word"`, `"dword"`, `"qword"`, `"fword"`, `"tbyte"`).
    #[must_use]
    pub const fn canonical_kw(self) -> &'static str {
        match self {
            Self::Byte => "byte",
            Self::Word => "word",
            Self::Dword => "dword",
            Self::Qword => "qword",
            Self::Fword => "fword",
            Self::Tbyte => "tbyte",
        }
    }

    /// MASM / `JWasm` pointer-qualified keyword (`"BYTE PTR"`, `"WORD PTR"`, etc.).
    #[must_use]
    pub const fn jwasm_ptr_kw(self) -> &'static str {
        match self {
            Self::Byte => "BYTE PTR",
            Self::Word => "WORD PTR",
            Self::Dword => "DWORD PTR",
            Self::Qword => "QWORD PTR",
            Self::Fword => "FWORD PTR",
            Self::Tbyte => "TBYTE PTR",
        }
    }

    /// Width in bytes.
    #[must_use]
    pub const fn byte_size(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Dword => 4,
            Self::Fword => 6,
            Self::Qword => 8,
            Self::Tbyte => 10,
        }
    }
}

/// Atomic lexical/structural component of a canonical [`Expr`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExprAtom {
    /// Preserved single- or double-quoted character/string literal (`'A'`, `"hello"`).
    Quoted(String),
    /// Hexadecimal integer literal (`0x1A` / `0XFF`) stored without `0x` prefix.
    HexLit {
        /// `true` when originally written with uppercase `0X`.
        upper_x: bool,
        /// Raw hexadecimal digits following `0x` / `0X`.
        digits: String,
    },
    /// Procedure-local label reference `.name` (stored without leading `.`).
    LocalLabel(String),
    /// Structure field separator `.` (`PSP.wEnvSeg`), lowered to `_` on `LLVM-MC` and `ARMASM`.
    MemberDot,
    /// Section origin token `$$`.
    SegBase,
    /// Location counter token `$`.
    CurrentPc,
    /// Identifier, register name, or decimal integer token (`[A-Za-z0-9_]+`).
    Word(String),
    /// Operators, punctuation, or whitespace preserved verbatim.
    Punct(String),
}

/// Structured canonical expression decomposed into [`ExprAtom`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expr {
    /// Ordered lexical atoms forming the expression.
    pub atoms: Vec<ExprAtom>,
}

impl Expr {
    /// Returns `true` if the expression contains no atoms.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.atoms.is_empty()
    }

    /// Returns `true` if any identifier token is a 16-bit x86 base/index register (`bx`, `bp`, `si`, `di`).
    #[must_use]
    pub fn has_16bit_addr_reg(&self) -> bool {
        self.atoms.iter().any(|atom| match atom {
            ExprAtom::Word(w) | ExprAtom::LocalLabel(w) => {
                matches!(w.to_ascii_lowercase().as_str(), "bx" | "bp" | "si" | "di")
            }
            _ => false,
        })
    }

    /// Attempts to evaluate a single-literal unsigned 32-bit integer constant (`42` or `0x2A`).
    #[must_use]
    pub fn as_u32_literal(&self) -> Option<u32> {
        let non_ws: Vec<&ExprAtom> = self
            .atoms
            .iter()
            .filter(|a| !matches!(a, ExprAtom::Punct(p) if p.trim().is_empty()))
            .collect();
        match non_ws.as_slice() {
            [ExprAtom::HexLit { digits, .. }] => u32::from_str_radix(digits, 16).ok(),
            [ExprAtom::Word(w)] => w.parse::<u32>().ok(),
            _ => None,
        }
    }

    /// Reconstructs the canonical source representation of this expression.
    #[must_use]
    pub fn canonical_text(&self) -> String {
        let mut out = String::new();
        for atom in &self.atoms {
            match atom {
                ExprAtom::Quoted(q) | ExprAtom::Word(q) | ExprAtom::Punct(q) => out.push_str(q),
                ExprAtom::HexLit { upper_x, digits } => {
                    out.push_str(if *upper_x { "0X" } else { "0x" });
                    out.push_str(digits);
                }
                ExprAtom::LocalLabel(lbl) => {
                    out.push('.');
                    out.push_str(lbl);
                }
                ExprAtom::MemberDot => out.push('.'),
                ExprAtom::SegBase => out.push_str("$$"),
                ExprAtom::CurrentPc => out.push('$'),
            }
        }
        out
    }
}

/// Structured memory reference operand (`[size] [seg: | rel] [addr][!]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemRef {
    /// Optional explicit pointer width (`byte`, `word`, `dword`, `qword`, `fword`, `tbyte`).
    pub size: Option<PtrSize>,
    /// Optional explicit x86 segment override (`cs:`, `ds:`, `es:`, `ss:`, `fs:`, `gs:`).
    pub seg: Option<SegmentOverride>,
    /// Whether RIP-relative `rel` addressing (`[rel sym]`) was specified.
    pub rip_rel: bool,
    /// Effective address expression inside `[...]`.
    pub addr: Expr,
    /// Whether ARM pre-indexed writeback (`[...]!`) was specified.
    pub pre_index_wb: bool,
}

/// Structured canonical instruction operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// Address-of expression `addr(sym)` (`OFFSET sym` on `JWasm`, bare `sym` elsewhere).
    AddrOf(Expr),
    /// Explicit short branch target `short <target>`.
    ShortTarget(Expr),
    /// Far memory indirect target `far [...]`.
    FarMem(MemRef),
    /// Far direct/symbolic target `far <expr>`.
    FarExpr(Expr),
    /// Width-qualified non-bracket expression (`dword <expr>`).
    SizedExpr {
        /// Explicit width qualifier.
        size: PtrSize,
        /// Underlying expression.
        expr: Expr,
    },
    /// Bracketed memory reference (`[...]`, `word [bx]`, `[rel sym]`, `[sp, #-16]!`).
    Mem(MemRef),
    /// ARM `#`-prefixed immediate operand (`#imm` / `#expr`).
    ImmHash(Expr),
    /// ARM register list enclosed in `{...}` (`{r4, r5, lr}`).
    BraceList(Expr),
    /// Register, symbol, label, or general arithmetic expression.
    Expr(Expr),
}

/// Structured `ARMv4` / `ARMv7-A` Thumb-2 / `ARM64` canonical pseudo-instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArmPseudoOp {
    /// `uxtw xN, wM` zero-extending 32-to-64 register move (`mov wN, wM`).
    Uxtw {
        /// Destination 64-bit `xN` (or `wN`) register.
        rd: String,
        /// Source 32-bit `wM` register.
        rn: String,
    },
    /// `adr_sym rd, sym` PC-relative / `MOVW`+`MOVT` / `ADRP`+`ADD` symbol address load.
    AdrSym {
        /// Destination general-purpose register.
        rd: String,
        /// Target symbol expression.
        sym: Expr,
    },
    /// `mov_imm32 rd, imm` 32-bit constant / structure-offset load.
    MovImm32 {
        /// Destination general-purpose register.
        rd: String,
        /// Constant or symbolic expression (without leading `#`).
        imm: Expr,
    },
    /// `ldr_sym32 rt, sym` 32-bit word load from symbol address (`rd` used as address/dest).
    LdrSym32 {
        /// Destination/address register.
        rt: String,
        /// Target symbol expression.
        sym: Expr,
    },
    /// `str_sym32 rt, tmp, sym` 32-bit word store to symbol address via scratch register `tmp`.
    StrSym32 {
        /// Value register to store.
        rt: String,
        /// Scratch address register.
        tmp: String,
        /// Target symbol expression.
        sym: Expr,
    },
    /// `call_iat __imp_ApiName` indirect IAT call via `r12` (`ARM32`) or `x16` (`ARM64`).
    CallIat {
        /// Target `__imp_*` IAT slot expression.
        sym: Expr,
    },
    /// `pac_prolog` (`PACIASP`, `HINT #25`) ARM64 pointer-authentication prologue.
    PacProlog,
    /// `pac_epilog` (`AUTIASP`, `HINT #29`) ARM64 pointer-authentication epilogue.
    PacEpilog,
    /// `bti_c` (`BTI c`, `HINT #34`) ARM64 branch-target-identification landing pad.
    BtiLanding,
}

/// Field entry inside a `@struc` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrucField {
    /// Field identifier (e.g. `wEnvSeg`).
    pub name: String,
    /// Element scalar width.
    pub width: DataWidth,
    /// Element count (`1` for scalar, `>1` for fixed array).
    pub count: usize,
    /// Source location of the field.
    pub span: SourceSpan,
}

/// Calling/framing flavor of a `@proc` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcKind {
    /// Standard near procedure (`@proc`).
    Near,
    /// 16-bit far procedure (`@proc_far`).
    Far,
    /// Windows x86-64 SEH framed procedure (`@proc_frame name, stack_alloc[, nonvol...]`).
    Win64Frame {
        /// Fixed stack allocation in bytes (`sub rsp, N`; must be a multiple of 8).
        stack_alloc: u32,
        /// Non-volatile general-purpose registers pushed in the prologue.
        saved_regs: Vec<String>,
    },
}

/// Statement inside a `@proc` body or top-level section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// Preserved ordinary comment line (`; ...`).
    Comment {
        /// Comment text without leading `;`.
        text: String,
        /// Source span.
        span: SourceSpan,
    },
    /// Local label `.name:` inside a procedure.
    LocalLabel {
        /// Label identifier without leading dot.
        name: String,
        /// Source span.
        span: SourceSpan,
    },
    /// Global/file-scope code or data label `name:`.
    GlobalLabel {
        /// Label identifier.
        name: String,
        /// Source span.
        span: SourceSpan,
    },
    /// Initialized data emission (`@data db|dw|dd|dq [name|-,] items...`).
    Data {
        /// Optional symbol label (`None` when `-` anonymous).
        label: Option<String>,
        /// Scalar width.
        width: DataWidth,
        /// Raw comma-separated item expressions/strings.
        items: String,
        /// Parsed structured item expression stream.
        typed_items: Expr,
        /// Source span.
        span: SourceSpan,
    },
    /// Zero/uninitialized reservation (`@res byte|word|dword|qword name, count` or zero-filled `dup`).
    Reserve {
        /// Symbol label.
        label: String,
        /// Scalar width.
        width: DataWidth,
        /// Raw element count expression or integer.
        count_expr: String,
        /// Parsed structured count expression.
        typed_count: Expr,
        /// Source span.
        span: SourceSpan,
    },
    /// Power-of-two zero-byte alignment (`@align N`).
    AlignZero {
        /// Alignment in bytes (e.g. `2`, `4`, `8`, `16`).
        align_bytes: usize,
        /// Source span.
        span: SourceSpan,
    },
    /// Structured Win64 epilogue + `ret` matching `@proc_frame` (`@epilog_ret`).
    Win64EpilogRet {
        /// Source span.
        span: SourceSpan,
    },
    /// CPU instruction (`mnemonic [op1, op2, ...]`).
    Instruction {
        /// Lowercase mnemonic (may include `rep`/`lock` prefix if separated, e.g. `rep movsw` or `mov`).
        mnemonic: String,
        /// Parsed comma-separated operand strings in canonical syntax.
        operands: Vec<String>,
        /// Strongly typed parsed operands matching `operands`.
        typed_operands: Vec<Operand>,
        /// Optional classified ARMv4/ARMv7/ARM64 pseudo-operation.
        arm_pseudo: Option<ArmPseudoOp>,
        /// Source span.
        span: SourceSpan,
    },
}

/// Top-level declaration in a [`CanonicalModule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopItem {
    /// `@include "rel/path.inc"`.
    Include {
        /// Relative path to included `.inc` file.
        path: String,
        /// Source span.
        span: SourceSpan,
    },
    /// `@section <kind>`.
    Section {
        /// Target section kind.
        kind: SectionKind,
        /// Source span.
        span: SourceSpan,
    },
    /// `@global <symbol>` export.
    Global {
        /// Exported symbol name.
        symbol: String,
        /// Source span.
        span: SourceSpan,
    },
    /// `@extern <symbol>, <kind>` external symbol or DLL IAT import (`kind` = `proc` | `dword` | `qword`).
    Extern {
        /// Symbol identifier.
        symbol: String,
        /// External symbol class (`proc`, `dword`, `qword`).
        kind: String,
        /// Source span.
        span: SourceSpan,
    },
    /// `@const NAME = EXPR` with documentation.
    Const {
        /// Attached `;; @const` documentation block.
        doc: DocBlock,
        /// Constant name.
        name: String,
        /// Raw constant expression.
        expr: String,
        /// Parsed structured constant expression.
        typed_expr: Expr,
        /// Source span.
        span: SourceSpan,
    },
    /// `@struc NAME, EXPECTED_BYTES` definition with assemble-time size assertion.
    Struc {
        /// Attached `;; @struc` documentation block.
        doc: DocBlock,
        /// Structure name.
        name: String,
        /// Expected byte size verified both statically and at assemble time.
        expected_size: usize,
        /// Ordered structure fields.
        fields: Vec<StrucField>,
        /// Source span.
        span: SourceSpan,
    },
    /// `@proc` / `@proc_far` / `@proc_frame` procedure definition.
    Proc {
        /// Attached `;; @proc` documentation block.
        doc: DocBlock,
        /// Procedure identifier.
        name: String,
        /// Procedure framing kind.
        kind: ProcKind,
        /// Body statements.
        body: Vec<Stmt>,
        /// Source span.
        span: SourceSpan,
    },
    /// Top-level data, label, alignment, or entry trampoline statement outside `@proc`.
    Stmt(Stmt),
}

/// Complete parsed canonical assembly file (`.asm` or `.inc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalModule {
    /// Logical or physical file path.
    pub file_path: String,
    /// Top-of-file `;; @file`, `;; @isa`, `;; @desc` documentation block.
    pub file_doc: DocBlock,
    /// Declared `@cpu` ISA (`None` only for ISA-agnostic constant `.inc` headers).
    pub cpu: Option<CpuIsa>,
    /// Declared `@format` layout.
    pub format: BinaryFormat,
    /// Optional `@entry <symbol>` entrypoint for executable formats.
    pub entry: Option<String>,
    /// Optional `@safeseh <symbol>` IA-32 `/SAFESEH` exception handler symbol.
    pub safeseh: Option<String>,
    /// Ordered top-level items.
    pub items: Vec<TopItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_formats_sections_widths_segments_and_ptr_sizes() {
        assert_eq!(BinaryFormat::parse("inc"), Some(BinaryFormat::Include));
        assert_eq!(BinaryFormat::parse("com"), Some(BinaryFormat::Com));
        assert_eq!(
            BinaryFormat::parse("com3part"),
            Some(BinaryFormat::Com3Part)
        );
        assert_eq!(BinaryFormat::parse("ne16"), Some(BinaryFormat::Bin16));
        assert_eq!(BinaryFormat::parse("mz"), Some(BinaryFormat::Mz16));
        assert_eq!(BinaryFormat::parse("pe32"), Some(BinaryFormat::Coff32));
        assert_eq!(BinaryFormat::parse("pe64"), Some(BinaryFormat::Coff64));
        assert_eq!(BinaryFormat::parse("armv4"), Some(BinaryFormat::ArmV4Pe));
        assert_eq!(BinaryFormat::parse("armv7"), Some(BinaryFormat::ArmV7Pe));
        assert_eq!(BinaryFormat::parse("arm64"), Some(BinaryFormat::Arm64Pe));
        assert_eq!(BinaryFormat::parse("bogus"), None);

        assert_eq!(SectionKind::parse("resident"), Some(SectionKind::Resident));
        assert_eq!(
            SectionKind::parse("transient"),
            Some(SectionKind::Transient)
        );
        assert_eq!(SectionKind::parse("init"), Some(SectionKind::Init));
        assert_eq!(SectionKind::parse(".text"), Some(SectionKind::Text));
        assert_eq!(SectionKind::parse("rodata"), Some(SectionKind::Rdata));
        assert_eq!(SectionKind::parse(".data"), Some(SectionKind::Data));
        assert_eq!(SectionKind::parse(".bss"), Some(SectionKind::Bss));
        assert_eq!(SectionKind::parse("unknown"), None);

        assert_eq!(DataWidth::parse("byte").map(DataWidth::byte_size), Some(1));
        assert_eq!(DataWidth::parse("dw").map(DataWidth::byte_size), Some(2));
        assert_eq!(DataWidth::parse("dd").map(DataWidth::byte_size), Some(4));
        assert_eq!(DataWidth::parse("qword").map(DataWidth::byte_size), Some(8));
        assert_eq!(DataWidth::parse("oword"), None);

        for (raw, expected, pfx) in [
            ("CS:bx", SegmentOverride::Cs, "cs:"),
            ("ds:si", SegmentOverride::Ds, "ds:"),
            ("es:di", SegmentOverride::Es, "es:"),
            ("ss:bp", SegmentOverride::Ss, "ss:"),
            ("fs:0x30", SegmentOverride::Fs, "fs:"),
            ("gs:0x60", SegmentOverride::Gs, "gs:"),
        ] {
            assert_eq!(
                SegmentOverride::parse_prefix(raw),
                Some((expected, &raw[3..]))
            );
            assert_eq!(expected.as_prefix(), pfx);
        }
        assert_eq!(SegmentOverride::parse_prefix("cs:"), None);
        assert_eq!(SegmentOverride::parse_prefix("ax:bx"), None);

        for (raw, sz, canon, jw, bytes) in [
            ("byte [bx]", PtrSize::Byte, "byte", "BYTE PTR", 1),
            ("WORD [bx]", PtrSize::Word, "word", "WORD PTR", 2),
            ("dword [eax]", PtrSize::Dword, "dword", "DWORD PTR", 4),
            ("qword [rax]", PtrSize::Qword, "qword", "QWORD PTR", 8),
            ("fword [eax]", PtrSize::Fword, "fword", "FWORD PTR", 6),
            ("tbyte [eax]", PtrSize::Tbyte, "tbyte", "TBYTE PTR", 10),
        ] {
            let parsed = PtrSize::parse_prefix(raw);
            assert_eq!(parsed, Some((sz, &raw[(canon.len() + 1)..])));
            assert_eq!(sz.canonical_kw(), canon);
            assert_eq!(sz.jwasm_ptr_kw(), jw);
            assert_eq!(sz.byte_size(), bytes);
        }
        assert_eq!(PtrSize::parse_prefix("byte"), None);
    }

    #[test]
    fn expr_and_docblock_helpers_roundtrip() {
        let mut doc = DocBlock::default();
        assert!(doc.is_empty());
        doc.tags.push(("file".into(), "test.asm".into()));
        assert!(!doc.is_empty());
        assert_eq!(doc.get("FILE"), Some("test.asm"));
        assert_eq!(doc.get("missing"), None);

        let empty = Expr::default();
        assert!(empty.is_empty());
        assert!(!empty.has_16bit_addr_reg());
        assert_eq!(empty.as_u32_literal(), None);

        let reg_expr = Expr {
            atoms: vec![
                ExprAtom::Word("bx".into()),
                ExprAtom::Punct(" + ".into()),
                ExprAtom::HexLit {
                    upper_x: true,
                    digits: "10".into(),
                },
            ],
        };
        assert!(!reg_expr.is_empty());
        assert!(reg_expr.has_16bit_addr_reg());
        assert_eq!(reg_expr.as_u32_literal(), None);
        assert_eq!(reg_expr.canonical_text(), "bx + 0X10");

        let hex_only = Expr {
            atoms: vec![ExprAtom::HexLit {
                upper_x: false,
                digits: "2A".into(),
            }],
        };
        assert_eq!(hex_only.as_u32_literal(), Some(42));

        let dec_only = Expr {
            atoms: vec![ExprAtom::Word("123".into())],
        };
        assert_eq!(dec_only.as_u32_literal(), Some(123));

        let full = Expr {
            atoms: vec![
                ExprAtom::Quoted("'x'".into()),
                ExprAtom::LocalLabel("lp".into()),
                ExprAtom::Word("PSP".into()),
                ExprAtom::MemberDot,
                ExprAtom::Word("seg".into()),
                ExprAtom::SegBase,
                ExprAtom::CurrentPc,
            ],
        };
        assert_eq!(full.canonical_text(), "'x'.lpPSP.seg$$$");
    }
}
