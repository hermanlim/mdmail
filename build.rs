//! Build script for mdmail on macOS: compiles the DNS resolver helper and the AppKit
//! bridge (platform/macos.m, ui/webview/macos.m) and links the frameworks it uses.
fn main() {
    println!("cargo:rerun-if-changed=src/platform/dns.c");
    cc::Build::new().file("src/platform/dns.c").compile("mdmail_dns");
    println!("cargo:rustc-link-lib=resolv");
    build_macos_desktop();
}

fn build_macos_desktop() {
    println!("cargo:rerun-if-changed=src/platform/macos.m");
    println!("cargo:rerun-if-changed=src/ui/webview/macos.m");
    cc::Build::new().files(["src/platform/macos.m", "src/ui/webview/macos.m"]).flag("-fobjc-arc").flag("-fblocks").compile("mdmail_desktop");
    for framework in ["AppKit", "CoreGraphics", "CoreServices", "CFNetwork", "QuartzCore", "UserNotifications", "WebKit"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
