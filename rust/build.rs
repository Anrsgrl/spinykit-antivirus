// The GNU toolchain can't link Microsoft's static WebView2 loader, so the app loads WebView2Loader.dll
// (Microsoft redistributable, x64, from the WebView2 SDK) from its own folder. Copy it next to the exe.
fn main() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    // OUT_DIR is target/<profile>/build/<pkg>[/<hash>]/out; the exe goes to target/<profile>
    let exe_dir = out.ancestors().find(|p| p.file_name().is_some_and(|n| n == "build")).unwrap().parent().unwrap();
    std::fs::copy("WebView2Loader.dll", exe_dir.join("WebView2Loader.dll")).unwrap();
    println!("cargo:rerun-if-changed=WebView2Loader.dll");
}
