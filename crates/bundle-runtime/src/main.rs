fn main() -> bundle_core::Result<()> {
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let code = bundle_runtime::run_embedded(&mut std::fs::File::open("/proc/self/exe")?, &args)?;
    std::process::exit(code)
}

// ELF note for shared-mime-info. The footer remains authoritative for verification.
#[repr(C, align(4))]
struct Note {
    namesz: u32,
    descsz: u32,
    kind: u32,
    owner: [u8; 8],
    value: [u8; 16],
}
#[used]
#[unsafe(link_section = ".note.bundle")]
static BUNDLE_NOTE: Note = Note {
    namesz: 7,
    descsz: 16,
    kind: 1,
    owner: *b"Bundle\0\0",
    value: *b"OS-MEDUSA-BNDL01",
};
