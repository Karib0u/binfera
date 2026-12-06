#![cfg(feature = "decompiler")]
//! Go programs: names from the function table, Go's calling conventions, standard library
//! signatures from Ghidra's API snapshots, and the goroutine register.
use binfera::decompiler::{
    decompile_all, BatchEvent, BatchOptions, DecompileError, DecompilerSession,
};
use binfera::extract::image::LoadedImage;

/// Go 1.27, Windows x86-64, the register ABI; source and build command beside it.
const REGISTER_ABI: &[u8] = include_bytes!("fixtures/go/register_abi.exe");
#[cfg(feature = "capa-corpus")]
/// Go 1.16.2, Windows x86-64: the stack ABI, from before Go 1.17.
const STACK_ABI_X64: &[u8] =
    include_bytes!("../../tests/testfiles/4122acca2f9ea98fc3f3ad040688e4ce.exe_");
#[cfg(feature = "capa-corpus")]
/// Go 1.22.1, Linux i386: the stack ABI, which 386 keeps.
const I386_ELF: &[u8] = include_bytes!(
    "../../tests/testfiles/3da7c2c70a2d93ac4643f20339d5c7d61388bddd77a4a5fd732311efad78e535.elf_"
);

/// A function's entry, by its Go name.
fn entry(sample: &[u8], name: &str) -> anyhow::Result<u64> {
    let image = LoadedImage::parse(sample)?;
    let go = binfera::golang::parse(&image).ok_or_else(|| anyhow::anyhow!("not a Go binary"))?;
    go.functions
        .functions
        .iter()
        .find(|function| function.name == name)
        .map(|function| function.entry)
        .ok_or_else(|| anyhow::anyhow!("no function {name}"))
}

#[test]
fn overlapping_globals_do_not_leak_between_requests() -> anyhow::Result<()> {
    let mut session = DecompilerSession::from_pe(REGISTER_ABI)?;
    let scan_header = entry(REGISTER_ABI, "runtime.mallocgcSmallScanHeader")?;
    let noscan = entry(REGISTER_ABI, "runtime.mallocgcSmallNoscan")?;
    let first = session.decompile_function(scan_header)?.text;
    session.decompile_function(noscan)?;
    assert_eq!(session.decompile_function(scan_header)?.text, first);
    Ok(())
}

#[test]
fn register_abi_names_signatures_and_goroutine() -> anyhow::Result<()> {
    let mut session = DecompilerSession::from_bytes(REGISTER_ABI)?;
    let output = session.decompile_function(entry(REGISTER_ABI, "main.readFirst")?)?;
    println!("{}\n{:?}", output.text, output.warnings);
    assert_eq!(
        serde_json::to_value(output.calling_convention)?,
        serde_json::json!("go_windows_x64")
    );
    assert_eq!(output.name.as_deref(), Some("main.readFirst"));
    // The string argument arrives in RAX and RBX, so the function has two parameters.
    assert!(
        output
            .text
            .contains("main.readFirst(uint8 *param_1,int param_2)"),
        "{}",
        output.text
    );
    // Standard library calls take their snapshot signatures: a string argument, results in a
    // structure laid out like the registers that hold them.
    assert!(
        output.text.contains("= os.OpenFile(name,0,0);"),
        "{}",
        output.text
    );
    assert!(
        output.text.contains(".~r1.tab == NULL") || output.text.contains(".~r1.tab != NULL"),
        "{}",
        output.text
    );
    assert!(output.text.contains("os.(*File).Read("), "{}", output.text);
    // The verified stack-growth check is runtime scaffolding.
    assert!(
        !output.text.contains("CURRENT_G.stackguard0")
            && !output.text.contains("runtime.morestack"),
        "{}",
        output.text
    );
    assert!(!output.text.contains("unaff_R14"), "{}", output.text);
    assert!(!output.text.contains("in_RAX"), "{}", output.text);
    // Go's names for the core types: an eight-byte integer is never `int8`.
    let words: Vec<&str> = output
        .text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .collect();
    assert!(
        !words.contains(&"int8") && words.contains(&"undefined8"),
        "{}",
        output.text
    );
    // A known no-return runtime function ends its path.
    let main = session.decompile_function(entry(REGISTER_ABI, "main.main")?)?;
    assert!(main.text.contains("os.Exit(2);"), "{}", main.text);
    assert_eq!(
        session
            .decompile_function(entry(REGISTER_ABI, "main.readFirst")?)?
            .text,
        output.text
    );
    Ok(())
}

#[test]
fn pcvalue_returns_baseline_when_type_recovery_reaches_its_limit() -> anyhow::Result<()> {
    let address = entry(REGISTER_ABI, "runtime.pcvalue")?;
    let mut session = DecompilerSession::from_bytes(REGISTER_ABI)?;
    let ordinary = session.decompile_function(address)?;
    assert!(ordinary.text.contains("runtime.pcvalue("));
    assert!(ordinary.text.contains("runtime.panicBounds();"));
    assert!(!ordinary.text.contains("runtime.morestack"));
    assert!(ordinary.incomplete);
    assert!(ordinary
        .warnings
        .iter()
        .any(|warning| warning.contains("Type propagation algorithm not settling")));
    assert_eq!(ordinary.timings.analysis_passes, 1);
    session.set_resource_retry_limits();
    let retry = session.decompile_function(address)?;
    assert_eq!(retry.text, ordinary.text);
    assert_eq!(retry.timings.analysis_passes, 1);
    assert_eq!(retry.timings.data_ms, 0.0);
    assert_eq!(retry.timings.inference_ms, 0.0);
    Ok(())
}

#[test]
fn earlier_batch_functions_do_not_change_global_labels() -> anyhow::Result<()> {
    let address = entry(REGISTER_ABI, "runtime.mallocgcSmallScanHeader")?;
    let isolated = DecompilerSession::from_bytes(REGISTER_ABI)?.decompile_function(address)?;
    let mut batch = None;
    let result = decompile_all(REGISTER_ABI, &BatchOptions::default(), |event| {
        if let BatchEvent::Function(record) = event {
            if record.address == address {
                batch = Some(record);
                return Err(DecompileError::Output("captured target function".into()));
            }
        }
        Ok(())
    });
    assert!(matches!(result, Err(DecompileError::Output(_))));
    let batch = batch.ok_or_else(|| anyhow::anyhow!("batch did not reach the target function"))?;
    assert_eq!(batch.text.as_deref(), Some(isolated.text.as_str()));
    assert_eq!(batch.warnings, Some(isolated.warnings));
    assert_eq!(batch.notes, Some(isolated.notes));
    Ok(())
}

#[cfg(feature = "capa-corpus")]
#[test]
fn stack_abi_before_go_1_17() -> anyhow::Result<()> {
    let mut session = DecompilerSession::from_pe(STACK_ABI_X64)?;
    let output = session.decompile_function(entry(STACK_ABI_X64, "main.appendToFile")?)?;
    println!("{}\n{:?}", output.text, output.warnings);
    assert_eq!(
        serde_json::to_value(output.calling_convention)?,
        serde_json::json!("go_windows_x64")
    );
    // Every function uses the stack ABI; results come back on the stack too.
    assert!(
        output.text.contains("void abi0 main.appendToFile("),
        "{}",
        output.text
    );
    assert!(output.text.contains("= os.Stat(name);"), "{}", output.text);
    assert!(
        output.text.contains("os.OpenFile(name_00,0x401,0x180)"),
        "{}",
        output.text
    );
    // Go 1.16's write barrier takes the value in a named register and the destination in RDI.
    assert!(
        output.text.contains("runtime.gcWriteBarrierCX(value,"),
        "{}",
        output.text
    );
    assert!(!output.text.contains("in_RAX"), "{}", output.text);
    // Before Go 1.17 the stack check reads the goroutine through RCX, loaded from TLS.
    assert!(
        !output.text.contains("runtime.morestack"),
        "{}",
        output.text
    );
    // Go strings are counted, not terminated: each literal is exactly the length passed beside
    // it (`errors.Wrap(err, msg, len)` before the register ABI), never a run into neighbours.
    for (literal, length) in [
        ("\"destination file does not exist\",0x1f", 31),
        ("\"failed opening destination file\",0x1f", 31),
        ("\"failed appending compressed to destination\",0x2a", 42),
    ] {
        assert!(output.text.contains(literal), "{literal}\n{}", output.text);
        assert_eq!(literal.split('"').nth(1).map(str::len), Some(length));
    }
    assert_eq!(output.text.matches('"').count(), 6, "{}", output.text);
    Ok(())
}

#[cfg(feature = "capa-corpus")]
#[test]
fn i386_elf_uses_the_stack_abi() -> anyhow::Result<()> {
    let mut session = DecompilerSession::from_bytes(I386_ELF)?;
    let output = session.decompile_function(entry(I386_ELF, "main.main")?)?;
    println!("{}\n{:?}", output.text, output.warnings);
    assert_eq!(
        serde_json::to_value(output.calling_convention)?,
        serde_json::json!("go_system_v_x86")
    );
    assert_eq!(output.name.as_deref(), Some("main.main"));
    assert!(
        output.text.contains("runtime.printstring(s);"),
        "{}",
        output.text
    );
    assert!(
        output.text.contains("runtime.printint((int64)"),
        "{}",
        output.text
    );
    Ok(())
}

#[test]
fn units_are_refused_for_go() -> anyhow::Result<()> {
    let mut session = DecompilerSession::from_bytes(REGISTER_ABI)?;
    let error = session
        .decompile_unit(&[entry(REGISTER_ABI, "main.main")?])
        .err()
        .ok_or_else(|| anyhow::anyhow!("a Go unit was built"))?;
    assert!(error.to_string().contains("Visual C"), "{error}");
    Ok(())
}
