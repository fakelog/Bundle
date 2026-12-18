fn main() -> bundle_core::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let code = bundle_runtime::run(&mut std::fs::File::open("/proc/self/exe")?, &args)?;
    std::process::exit(code)
}
