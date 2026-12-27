fn main() {
    println!("cargo:rerun-if-changed=assets/saturn-uninstaller.ico");
    println!("cargo:rerun-if-changed=assets/saturn-uninstaller.rc");
    embed_resource::compile("assets/saturn-uninstaller.rc", embed_resource::NONE)
        .manifest_required()
        .expect("compile the Saturn Uninstaller icon resource");
}
