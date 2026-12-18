fn main() -> bundle_core::Result<()> {
    bundle_runtime::run(&mut std::fs::File::open("/proc/self/exe")?)
}
