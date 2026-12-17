//! Stage R-B noncryptographic reference application CLI binary (`cipherrep-refapp`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    cipherrep_refapp::cli::run_from_env()
}
