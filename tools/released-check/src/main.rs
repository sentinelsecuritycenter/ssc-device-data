//! The publisher's guard, as the Mirror's publish job runs it after sealing and before the upload (src/lib.rs):
//!
//!   ssc-released-check <out/site>
//!
//! Exit 0: every released reader reads the set as it is; 1: one does not – nothing may be uploaded; 2: usage.

use ssc_released_check::check_1_7;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, site] = args.as_slice() else {
        eprintln!("usage: ssc-released-check <out/site>");
        return ExitCode::from(2);
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    match check_1_7(Path::new(site), now) {
        Ok(said) => {
            println!("the released 1.7 reader reads this set as it is: {said}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("::error::the released 1.7 reader does not read this set as it is – not published: {e}");
            ExitCode::from(1)
        }
    }
}
