fn main() {
    #[cfg(windows)]
    {
        let ico = std::path::Path::new("assets/tokenprotector.ico");
        if ico.exists() {
            println!("cargo:rerun-if-changed=assets/tokenprotector.ico");
            let mut res = winres::WindowsResource::new();
            res.set_icon("assets/tokenprotector.ico");
            let _ = res.compile();
        }
    }
}
