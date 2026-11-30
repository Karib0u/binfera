#![cfg(feature = "native")]
use binfera_ghidra::{Language, Session};

// Keep this timing check in its own test process. Other native tests share a
// process-wide engine mutex; waiting for them is outside the analysis deadline.
#[test]
fn deadline_is_checked_during_translation() -> Result<(), Box<dyn std::error::Error>> {
    let mut session = Session::new(Language::X86Windows64)?;
    let mut bytes = vec![0x90; 60_000];
    bytes.push(0xc3);
    session.add_section(0x1000, &bytes, true, true)?;
    session.add_function(0x1000, "long_function", false)?;
    for baseline in [false, true] {
        let started = std::time::Instant::now();
        let result = if baseline {
            session.decompile_baseline(0x1000, 1, 100_000, 10_000_000, false)
        } else {
            session.decompile(0x1000, 1, 100_000, 10_000_000)
        };
        let error = result.err().ok_or("expected deadline error")?;
        assert!(error.to_string().contains("deadline"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
    Ok(())
}

#[test]
fn baseline_analysis_and_printing_share_work() -> Result<(), Box<dyn std::error::Error>> {
    let mut session = Session::new(Language::X86Windows64)?;
    session.add_section(0x1000, &[0xb8, 42, 0, 0, 0, 0xc3], true, true)?;
    session.add_function(0x1000, "constant", false)?;
    // This leaf needs 185 units to analyze and 21 more to print.
    let ordinary = session.decompile(0x1000, 5_000, 1_000, 195)?;
    let error = session
        .decompile_baseline(0x1000, 5_000, 1_000, 195, false)
        .err()
        .ok_or("printing should exhaust the shared budget")?;
    assert_eq!(error.to_string(), "native work limit exceeded");
    let baseline = session.decompile_baseline(0x1000, 5_000, 1_000, 1_000, false)?;
    assert_eq!(baseline.text, ordinary.text);
    Ok(())
}
