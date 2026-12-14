fn main() {
    println!("cargo:rustc-check-cfg=cfg(yesdesk_standalone_helper)");
    println!("cargo:rustc-cfg=yesdesk_standalone_helper");
}
