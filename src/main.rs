//! Thin binary entry point: the user-facing artifact `lshell.rs`.

fn main() {
    std::process::exit(lshell_rs::run());
}
