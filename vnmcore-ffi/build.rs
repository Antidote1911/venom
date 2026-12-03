//! Windows: link WinFSP's DLL with DELAYLOAD, so the library loads even
//! where WinFSP is not installed (mounting then fails with a clear error).
//! A dependency's link arguments do not reach the final library, so the
//! linked artifact (this crate) must emit them itself.

fn main() {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") == "windows" && var("CARGO_CFG_TARGET_ENV") == "msvc" {
        let dll = match var("CARGO_CFG_TARGET_ARCH").as_str() {
            "x86"     => "winfsp-x86.dll",
            "aarch64" => "winfsp-a64.dll",
            _         => "winfsp-x64.dll",
        };
        println!("cargo:rustc-link-lib=dylib=delayimp");
        println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
    }
}
