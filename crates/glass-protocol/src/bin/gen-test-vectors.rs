fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "docs/test-vectors.json".into());
    let v = glass_protocol::test_vectors();
    if let Some(parent) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    println!("wrote {path}");
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}
