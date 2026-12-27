fn main() {
    println!("cargo:rerun-if-changed=assets/slopcleaner.ico");
    println!("cargo:rerun-if-changed=assets/slopcleaner.rc");
    embed_resource::compile("assets/slopcleaner.rc", embed_resource::NONE)
        .manifest_required()
        .expect("compile the SlopCleaner icon resource");
}
