fn main() -> bundle_core::Result<()> {
    // Keep the capability note linked even with section GC/LTO. This is
    // a format capability marker, not an authenticity or ABI claim.
    std::hint::black_box(&TREE_V1_NOTE);
    let direct = std::env::args_os()
        .nth(1)
        .is_none()
        .then(bundle_runtime::EmbeddedDirectInput::capture);
    bundle_runtime::enter_if_helper()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let code = bundle_runtime::run_embedded_entrypoint(&args, direct)?;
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

// Distinct PT_NOTE for tree-v1 authoring. Do not change .note.bundle,
// whose separate marker is used by shared-mime-info.
#[repr(C, align(4))]
struct TreeNote {
    namesz: u32,
    descsz: u32,
    kind: u32,
    owner: [u8; 12],
    value: [u8; 16],
}
#[used]
#[unsafe(link_section = ".note.bundle.tree-v1")]
static TREE_V1_NOTE: TreeNote = TreeNote {
    namesz: 11,
    descsz: 16,
    kind: 0x42544e31,
    owner: *b"BundleTree\0\0",
    value: *b"BNDL-TREE-V1-001",
};
