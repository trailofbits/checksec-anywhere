//! Implements checksec for ELF binaries
#[cfg(target_os = "linux")]
use either::Either;
use goblin::elf::dynamic::{
    DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DT_RPATH, DT_RUNPATH,
};
use goblin::elf::header::{machine_to_str, ET_DYN, ET_REL};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK};
#[cfg(feature = "disassembly")]
use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use goblin::elf::Elf;
use serde_derive::{Deserialize, Serialize};
#[cfg(feature = "disassembly")]
use std::convert::TryFrom;
use std::fmt;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(feature = "color")]
use yansi::Paint;

#[cfg(feature = "color")]
use crate::colorize_bool;
#[cfg(feature = "disassembly")]
use crate::disassembly::{has_stack_clash_protection, Bitness};
#[cfg(target_os = "linux")]
use crate::ldso::{LdSoError, LdSoLookup};
use crate::shared::{Endianness, Rpath, VecRpath};

static STC_CANARY_KWDS: [&str; 3] =
    ["__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"];

/// Relocation Read-Only mode: `None`, `Partial`, or `Full`
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Relro {
    None,
    Partial,
    Full,
}

impl fmt::Display for Relro {
    #[cfg(not(feature = "color"))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<7}",
            match *self {
                Self::None => "None",
                Self::Partial => "Partial",
                Self::Full => "Full",
            }
        )
    }
    #[cfg(feature = "color")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<7}",
            match *self {
                Self::None => "None".red(),
                Self::Partial => "Partial".yellow(),
                Self::Full => "Full".green(),
            }
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Nx {
    Na,
    Enabled,
    Disabled,
}

impl fmt::Display for Nx {
    #[cfg(not(feature = "color"))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<4}",
            match *self {
                Self::Na => "N/A",
                Self::Enabled => "NX Enabled",
                Self::Disabled => "NX Disabled",
            }
        )
    }
    #[cfg(feature = "color")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<4}",
            match *self {
                Self::Na => "N/A".yellow(),
                Self::Disabled => "NX Disabled".red(),
                Self::Enabled => "NX Enabled".green(),
            }
        )
    }
}

/// Position Independent Executable mode: `None`, `DSO`, `REL` or `PIE`
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum PIE {
    None,
    DSO,
    REL,
    PIE,
}

impl fmt::Display for PIE {
    #[cfg(not(feature = "color"))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<4}",
            match *self {
                Self::None => "None",
                Self::DSO => "DSO",
                Self::REL => "REL",
                Self::PIE => "Full",
            }
        )
    }
    #[cfg(feature = "color")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<4}",
            match *self {
                Self::None => "None".red(),
                Self::DSO => "DSO".yellow(),
                Self::REL => "REL".yellow(),
                Self::PIE => "Full".green(),
            }
        )
    }
}

/// Fortification status: `Full`, `Partial`, `None` or `Undecidable`
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Fortify {
    Full,
    Partial,
    None,
    Undecidable,
}

impl fmt::Display for Fortify {
    #[cfg(not(feature = "color"))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<11}",
            match self {
                Self::Full => "Full",
                Self::Partial => "Partial",
                Self::None => "None",
                Self::Undecidable => "Undecidable",
            }
        )
    }
    #[cfg(feature = "color")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<11}",
            match self {
                Self::Full => "Full".green(),
                Self::Partial => "Partial".bright_green(),
                Self::None => "None".red(),
                Self::Undecidable => "Undecidable".yellow(),
            }
        )
    }
}

/// Checksec result struct for ELF32/64 binaries
///
/// **Example**
///
/// ```rust
/// use checksec::elf::CheckSecResults;
/// use goblin::elf::Elf;
/// use std::fs;
///
/// pub fn print_results(binary: &String) {
///     if let Ok(buf) = fs::read(binary) {
///         if let Ok(elf) = Elf::parse(&buf) {
///             println!("{:#?}", CheckSecResults::parse(&elf, &buf));
///         }
///     }
/// }
/// ```
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CheckSecResults {
    pub architecture: String,
    // bitness info
    pub bitness: u64,
    // endianness info
    pub endianness: Endianness,
    // describes if the binary is dynamically linked
    pub dyn_linking: bool,
    // Interpreter
    pub interpreter: String,
    /// Stack Canary (*CFLAGS=*`-fstack-protector*`)
    pub canary: bool,
    /// Clang Control Flow Integrity (*CFLAGS=*`-fsanitize=cfi-*`)
    pub clang_cfi: bool,
    /// `Clang SafeStack` (*CFLAGS=*`-fsanitize=safe-stack`)
    pub clang_safestack: bool,
    /// Stack Clash Protection (*CFLAGS=*`-fstack-clash-protection`)
    pub stack_clash_protection: bool,
    /// Fortify (*CFLAGS=*`-D_FORTIFY_SOURCE`)
    pub fortify: Fortify,
    /// Fortified functions
    pub fortified: u32,
    /// Fortifiable functions
    pub fortifiable: u32,
    /// No Execute
    pub nx: Nx,
    /// Position Inpendent Executable (*CFLAGS=*`-pie -fPIE`)
    pub pie: PIE,
    /// Relocation Read-Only
    pub relro: Relro,
    // contains asan instrumentation
    pub asan: bool,
    // When disabled, ELF tends to combine program headers with the executable text section
    pub seperate_code: bool,
    /// Run-time search path (`DT_RPATH`)
    pub rpath: VecRpath,
    /// Run-time search path (`DT_RUNTIME`)
    pub runpath: VecRpath,
    /// Linked dynamic libraries
    pub dynlibs: Vec<String>,
    // number of symbols
    pub symbol_count: usize,
}

impl CheckSecResults {
    #[must_use]
    pub fn parse(elf: &Elf, bytes: &[u8]) -> Self {
        let (fortified, fortifiable) = elf.has_fortified();
        let fortify = match (fortified, fortifiable) {
            (0, 0) => Fortify::Undecidable,
            (f, v) if f == v => Fortify::Full,
            (0, _) => Fortify::None,
            (f, v) if f < v => Fortify::Partial,
            _ => Fortify::Undecidable, // This case should never happen
        };
        Self {
            architecture: elf.get_architecture(),
            bitness: if elf.is_64 { 64 } else { 32 },
            endianness: if elf.little_endian {
                Endianness::Little
            } else {
                Endianness::Big
            },
            dyn_linking: elf.dynamic.is_some(),
            interpreter: match elf.interpreter {
                Some(path) => path.to_string(),
                None => "Unknown".into(),
            },
            canary: elf.has_canary(),
            clang_cfi: elf.has_clang_cfi(),
            clang_safestack: elf.has_clang_safestack(),
            fortify,
            fortified,
            fortifiable,
            stack_clash_protection: elf.has_stack_clash_protection(bytes),
            nx: elf.has_nx(),
            pie: elf.has_pie(),
            relro: elf.has_relro(),
            asan: elf.has_asan(),
            seperate_code: elf.has_seperate_code_section(),
            rpath: elf.has_rpath(),
            runpath: elf.has_runpath(),
            dynlibs: elf
                .libraries
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            symbol_count: elf.symbol_count(),
        }
    }
}

impl fmt::Display for CheckSecResults {
    #[cfg(not(feature = "color"))]
    /// Human-readable output without terminal styles
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Architecture: {} Bitness: {} Endianness: {} Dynamic Linking: {} Interpreter: {} \
            Canary: {} CFI: {} SafeStack: {} StackClash: {} Fortify: {} Fortified: {:2} \
            Fortifiable: {:2} NX: {} PIE: {} Relro: {} ASan: {} Seperate Code: {} RPATH: {} RUNPATH: {} Symbols: {}",
            self.architecture,
            self.bitness,
            self.endianness,
            self.dyn_linking,
            self.interpreter,
            self.canary,
            self.clang_cfi,
            self.clang_safestack,
            self.stack_clash_protection,
            self.fortify,
            self.fortified,
            self.fortifiable,
            self.nx,
            self.pie,
            self.relro,
            self.asan,
            self.seperate_code,
            self.rpath,
            self.runpath,
            self.symbol_count,
        )
    }
    #[cfg(feature = "color")]
    /// Colorized human readable format output
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            "Architecture:".bold(),
            self.architecture,
            "Bitness:".bold(),
            self.bitness,
            "Endianness:".bold(),
            self.endianness,
            "Dynamic Linking:".bold(),
            self.dyn_linking,
            "Interpreter:".bold(),
            self.interpreter,
            "Canary:".bold(),
            colorize_bool!(self.canary),
            "CFI:".bold(),
            colorize_bool!(self.clang_cfi),
            "SafeStack:".bold(),
            colorize_bool!(self.clang_safestack),
            "StackClash:".bold(),
            colorize_bool!(self.stack_clash_protection),
            "Fortify:".bold(),
            self.fortify,
            "Fortified:".bold(),
            self.fortified,
            "Fortifiable:".bold(),
            self.fortifiable,
            "NX:".bold(),
            self.nx,
            "PIE:".bold(),
            self.pie,
            "Relro:".bold(),
            self.relro,
            "ASan".bold(),
            colorize_bool!(!self.asan),
            "Seperate Code".bold(),
            colorize_bool!(self.seperate_code),
            "RPATH:".bold(),
            self.rpath,
            "RUNPATH:".bold(),
            self.runpath,
            "Symbols".bold(),
            self.symbol_count,
        )
    }
}

/// checksec Trait implementation for
/// [`goblin::elf::Elf`](https://docs.rs/goblin/latest/goblin/elf/struct.Elf.html)
///
/// **Example**
///
/// ```rust
/// use checksec::elf::Properties;
/// use goblin::elf::Elf;
/// use std::fs;
///
/// pub fn print_results(binary: &String) {
///     if let Ok(buf) = fs::read(binary) {
///         if let Ok(elf) = Elf::parse(&buf) {
///             println!("Canary: {}", elf.has_canary());
///         }
///     }
/// }
/// ```
pub trait Properties {
    /// get the target architecture for the binary
    fn get_architecture(&self) -> String;
    /// check for `__stack_chk_fail` or `__intel_security_cookie` in dynstrtab
    fn has_canary(&self) -> bool;
    /// check for symbols containing `.cfi` in dynstrtab
    fn has_clang_cfi(&self) -> bool;
    /// check for `__safestack_init` in dynstrtab
    fn has_clang_safestack(&self) -> bool;
    /// checks for Stack Clash Protection
    fn has_stack_clash_protection(&self, bytes: &[u8]) -> bool;
    /// check for symbols ending in `_chk` from dynstrtab
    fn has_fortify(&self) -> bool;
    /// counts fortified and fortifiable symbols from dynstrtab
    fn has_fortified(&self) -> (u32, u32);
    /// check `p_flags` of the `PT_GNU_STACK` ELF header
    fn has_nx(&self) -> Nx;
    /// check `d_val` of `DT_FLAGS`/`DT_FLAGS_1` of the `PT_DYN ELF` header
    fn has_pie(&self) -> PIE;
    /// check `d_val` is `DF_BIND_NOW` for `DT_FLAGS`/`DT_FLAGS_1` of the
    /// `PT_GNU_RELRO ELF` program header
    fn has_relro(&self) -> Relro;
    /// check the`.dynamic` section for `DT_RUNPATH` and return results in a
    /// `VecRpath`
    fn has_rpath(&self) -> VecRpath;
    /// check the `.dynamic` section for `DT_RPATH` and return results in a
    /// `VecRpath`
    fn has_runpath(&self) -> VecRpath;
    /// return the corresponding string from dynstrtab for a given `d_tag`
    fn get_dynstr_by_tag(&self, tag: u64) -> Option<&str>;
    // return the total number of symbols in the binary
    fn symbol_count(&self) -> usize;
    // return if the binary contains asan symbols (i.e., contains asan instrumentation)
    fn has_asan(&self) -> bool;
    // Check if the program headers are combined with the text section, resulting in
    fn has_seperate_code_section(&self) -> bool;
}

// readelf -s -W /lib/x86_64-linux-gnu/libc.so.6 | grep _chk
// Last update on Glibc 2.38
const FORTIFIABLE_FUNCTIONS: [&str; 83] = [
    "asprintf",
    "confstr",
    "dprintf",
    "explicit_bzero",
    "fdelt",
    "fgets",
    "fgets_unlocked",
    "fgetws",
    "fgetws_unlocked",
    "fprintf",
    "fread",
    "fread_unlocked",
    "fwprintf",
    "getcwd",
    "getdomainname",
    "getgroups",
    "gethostname",
    "getlogin_r",
    "gets",
    "getwd",
    "longjmp",
    "mbsnrtowcs",
    "mbsrtowcs",
    "mbstowcs",
    "memcpy",
    "memmove",
    "mempcpy",
    "memset",
    "obstack_printf",
    "obstack_vprintf",
    "poll",
    "ppoll",
    "pread",
    "pread64",
    "printf",
    "ptsname_r",
    "read",
    "readlink",
    "readlinkat",
    "realpath",
    "recv",
    "recvfrom",
    "snprintf",
    "sprintf",
    "stpcpy",
    "stpncpy",
    "strcat",
    "strcpy",
    "strlcat",
    "strlcpy",
    "strncat",
    "strncpy",
    "swprintf",
    "syslog",
    "ttyname_r",
    "vasprintf",
    "vdprintf",
    "vfprintf",
    "vfwprintf",
    "vprintf",
    "vsnprintf",
    "vsprintf",
    "vswprintf",
    "vsyslog",
    "vwprintf",
    "wcpcpy",
    "wcpncpy",
    "wcrtomb",
    "wcscat",
    "wcscpy",
    "wcslcat",
    "wcslcpy",
    "wcsncat",
    "wcsncpy",
    "wcsnrtombs",
    "wcsrtombs",
    "wcstombs",
    "wctomb",
    "wmemcpy",
    "wmemmove",
    "wmempcpy",
    "wmemset",
    "wprintf",
];
/*
 * TODO: static assert that FORTIFIABLE_FUNCTIONS is sorted
 * unstable library feature 'is_sorted':
 *   const _: () = assert!(FORTIFIABLE_FUNCTIONS.is_sorted(), "must be sorted for binary search");
 */

impl Properties for Elf<'_> {
    fn get_architecture(&self) -> String {
        machine_to_str(self.header.e_machine).to_string()
    }
    fn has_canary(&self) -> bool {
        for sym in &self.dynsyms {
            if let Some(name) = self.dynstrtab.get_at(sym.st_name) {
                if STC_CANARY_KWDS.iter().any(|kw| name.contains(kw)) {
                    return true;
                }
            }
        }
        false
    }
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    fn has_clang_cfi(&self) -> bool {
        for sym in &self.syms {
            if let Some(name) = self.strtab.get_at(sym.st_name) {
                if name.ends_with(".cfi") {
                    return true;
                }
            }
        }
        for sym in &self.dynsyms {
            if let Some(name) = self.dynstrtab.get_at(sym.st_name) {
                if name.ends_with(".cfi") || name == "__cfi_init" {
                    return true;
                }
            }
        }
        false
    }
    fn has_clang_safestack(&self) -> bool {
        for sym in &self.dynsyms {
            if let Some(name) = self.dynstrtab.get_at(sym.st_name) {
                if name == "__safestack_init" {
                    return true;
                }
            }
        }
        false
    }
    #[allow(unused_variables)]
    fn has_stack_clash_protection(&self, bytes: &[u8]) -> bool {
        for sym in &self.syms {
            if let Some(name) = self.strtab.get_at(sym.st_name) {
                if name == "__rust_probestack" {
                    return true;
                }
            }
        }
        #[cfg(not(feature = "disassembly"))]
        return false;
        #[cfg(feature = "disassembly")]
        self.section_headers
            .iter()
            .filter(|sh| {
                sh.sh_type == SHT_PROGBITS
                    && sh.sh_flags & u64::from(SHF_EXECINSTR | SHF_ALLOC)
                        == u64::from(SHF_EXECINSTR | SHF_ALLOC)
            })
            .any(|sh| {
                if let Some(execbytes) = bytes.get(
                    usize::try_from(sh.sh_offset).unwrap()
                        ..usize::try_from(sh.sh_offset + sh.sh_size).unwrap(),
                ) {
                    let bitness =
                        if self.is_64 { Bitness::B64 } else { Bitness::B32 };

                    has_stack_clash_protection(execbytes, bitness, sh.sh_addr)
                } else {
                    false
                }
            })
    }
    fn has_fortify(&self) -> bool {
        for sym in &self.dynsyms {
            if !sym.is_function() {
                continue;
            }
            if let Some(name) = self.dynstrtab.get_at(sym.st_name) {
                if name.starts_with("__") && name.ends_with("_chk") {
                    return true;
                }
            }
        }
        false
    }
    fn has_fortified(&self) -> (u32, u32) {
        let mut fortified_count: u32 = 0;
        let mut fortifiable_count: u32 = 0;
        for sym in &self.dynsyms {
            if !sym.is_function() {
                continue;
            }
            if let Some(name) = self.dynstrtab.get_at(sym.st_name) {
                if name.starts_with("__") && name.ends_with("_chk") {
                    fortified_count += 1;
                } else if FORTIFIABLE_FUNCTIONS.binary_search(&name).is_ok() {
                    fortifiable_count += 1;
                }
            }
        }
        (fortified_count, fortifiable_count + fortified_count)
    }
    fn has_nx(&self) -> Nx {
        if self.program_headers.is_empty() {
            return Nx::Na;
        }
        for header in &self.program_headers {
            if header.p_type == PT_GNU_STACK {
                if PF_X != header.p_flags & PF_X {
                    return Nx::Enabled;
                }
                break;
            }
        }
        Nx::Disabled
    }
    fn has_pie(&self) -> PIE {
        if self.header.e_type == ET_DYN {
            if let Some(dynamic) = &self.dynamic {
                if DF_1_PIE & dynamic.info.flags_1 == DF_1_PIE {
                    return PIE::PIE;
                }
            }
            return PIE::DSO;
        }
        if self.header.e_type == ET_REL {
            return PIE::REL;
        }
        PIE::None
    }
    fn has_relro(&self) -> Relro {
        for header in &self.program_headers {
            if header.p_type == PT_GNU_RELRO {
                if let Some(dynamic) = &self.dynamic {
                    if DF_BIND_NOW & dynamic.info.flags == DF_BIND_NOW
                        || DF_1_NOW & dynamic.info.flags_1 == DF_1_NOW
                    // binary not guaranteed to have both flags set. If either DF_BIND_NOW or DF_1_NOW are set, is is full Relro, as both flags disable lazy
                    {
                        return Relro::Full;
                    }
                }
                return Relro::Partial;
            }
        }
        Relro::None
    }
    fn has_rpath(&self) -> VecRpath {
        if self.dynamic.is_some() {
            if let Some(name) = self.get_dynstr_by_tag(DT_RPATH) {
                return VecRpath::new(
                    name.split(':')
                        .map(|path| Rpath::Yes(path.to_string()))
                        .collect(),
                );
            }
        }
        VecRpath::new(vec![Rpath::None])
    }
    fn symbol_count(&self) -> usize {
        self.syms.len()
    }
    fn has_runpath(&self) -> VecRpath {
        if self.dynamic.is_some() {
            if let Some(name) = self.get_dynstr_by_tag(DT_RUNPATH) {
                return VecRpath::new(
                    name.split(':')
                        .map(|path| Rpath::Yes(path.to_string()))
                        .collect(),
                );
            }
        }
        VecRpath::new(vec![Rpath::None])
    }
    fn get_dynstr_by_tag(&self, tag: u64) -> Option<&str> {
        if let Some(dynamic) = &self.dynamic {
            for dynamic in &dynamic.dyns {
                if dynamic.d_tag == tag {
                    #[allow(clippy::cast_possible_truncation)]
                    if let Some(name) =
                        self.dynstrtab.get_at(dynamic.d_val as usize)
                    {
                        return Some(name);
                    }
                }
            }
        }
        None
    }
    fn has_asan(&self) -> bool {
        // __asan_init prologue added to functions :https://codebrowser.dev/llvm/llvm/lib/Transforms/Instrumentation/AddressSanitizer.cpp.html#3012
        self.dynsyms.iter().any(|dynsym| {
            match self.dynstrtab.get_at(dynsym.st_name) {
                Some(sym_name) => sym_name == "__asan_init",
                _ => false,
            }
        })
    }
    fn has_seperate_code_section(&self) -> bool {
        // RX permissions at offset 0 indicates combined segments, since offset 0 contains ELF header info, not .text code
        !self
            .program_headers
            .iter()
            .any(|header| header.p_offset == 0 && header.is_executable())
    }
}

#[cfg(target_os = "linux")]
pub struct LibraryLookup {
    ldsolookup: LdSoLookup,
}

#[cfg(target_os = "linux")]
impl LibraryLookup {
    /// Initialize a library lookup handle for Elf files.
    ///
    /// # Errors
    /// Will fail if the ld.so.conf configuration can not be read or has an
    /// invalid format.
    pub fn new() -> Result<Self, LdSoError> {
        Ok(Self { ldsolookup: LdSoLookup::gen_lookup_dirs()? })
    }

    #[must_use]
    pub fn lookup(
        &self,
        binarypath: &Path,
        rpath: &VecRpath,
        runpath: &VecRpath,
        libfilename: &str,
    ) -> Option<PathBuf> {
        let parentbinpath = if let Some(parent) = binarypath.parent() {
            parent.to_str()
        } else {
            None
        };

        for rpath in rpath.iter().filter_map(|rpath| match rpath {
            Rpath::YesRW(ref str) | Rpath::Yes(ref str) => Some(str),
            Rpath::None => None,
        }) {
            let rpath = if let Some(p) = parentbinpath {
                Either::Left(rpath.replace("$ORIGIN", p))
            } else {
                Either::Right(rpath)
            };
            let path = Path::new(&rpath).join(libfilename);
            if path.is_file() {
                return Some(path);
            }
        }

        if let Some(path) = self.ldsolookup.search(libfilename) {
            return Some(path);
        }

        for runpath in runpath.iter().filter_map(|rpath| match rpath {
            Rpath::YesRW(ref str) | Rpath::Yes(ref str) => Some(str),

            Rpath::None => None,
        }) {
            let runpath = if let Some(p) = parentbinpath {
                Either::Left(runpath.replace("$ORIGIN", p))
            } else {
                Either::Right(runpath)
            };
            let path = Path::new(&runpath).join(libfilename);
            if path.is_file() {
                return Some(path);
            }
        }

        None
    }
}
