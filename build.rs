//! Puts the icon and version details into the .exe files.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-changed=assets/hproxee.ico");
    winresource::WindowsResource::new()
        .set_icon("assets/hproxee.ico")
        .set("ProductName", "hproxee")
        .set("FileDescription", "hproxee")
        .compile()
        .expect("cannot compile the Windows resources");
}
