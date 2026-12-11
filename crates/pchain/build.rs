// Embeds snapshots/fuji.txt and snapshots/mainnet.txt zlib-compressed (miniz_oxide, level 10).
// A missing mainnet.txt embeds nothing (the builder runs before it exists);
// opening an empty built-in snapshot then fails.
fn main() {
    for net in ["fuji", "mainnet"] {
        let src = format!("snapshots/{net}.txt");
        println!("cargo:rerun-if-changed={src}");
        let text = match std::fs::read(&src) {
            Ok(t) => t,
            Err(_) if net == "mainnet" => {
                println!("cargo:warning=no {src}: the built-in mainnet snapshot is empty");
                vec![]
            }
            Err(e) => panic!("read {src}: {e}"),
        };
        let z = if text.is_empty() { vec![] } else { miniz_oxide::deflate::compress_to_vec_zlib(&text, 10) };
        let out = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join(format!("{net}.snap.z"));
        std::fs::write(out, z).expect("write snapshot");
    }
}
