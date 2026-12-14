#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

fn main() {
    std::process::exit(crucible_lib::helper::run_stdio());
}
