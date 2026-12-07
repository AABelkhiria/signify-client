//! Where a recording run writes.

use std::error::Error;
use std::path::PathBuf;

use signify_keria_systest::{fixtures_root, recording_root};

#[test]
fn a_named_directory_replaces_the_tracked_fixtures() -> Result<(), Box<dyn Error>> {
    assert_eq!(recording_root(Some("/elsewhere".into()))?, PathBuf::from("/elsewhere"));
    assert_eq!(recording_root(None)?, fixtures_root()?);
    assert_eq!(recording_root(Some("".into()))?, fixtures_root()?);
    Ok(())
}
