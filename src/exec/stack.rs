//! Generic initial-stack layout and builder driven by an ABI auxv profile.
//!
//! The builder owns the mechanical `argc`/argv/envp layout, string
//! placement, optional executable-name/random areas, 16-byte alignment and
//! bounded allocation. ABI personalities register an [`AuxvProfile`] hook that
//! supplies the auxiliary-vector pair count and values for a stack kind. The
//! concrete tags and values live in the ABI personality.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Stack layout class requested from the ABI auxv profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackKind {
    /// Minimal initial stack used for fixed-address images.
    Static,
    /// Extended initial stack used for biased images.
    Dynamic,
}

/// Neutral image facts passed to an [`AuxvProfile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxvInput {
    pub page_size: u64,
    pub phdr: u64,
    pub phnum: u64,
    pub base: u64,
    pub entry: u64,
    /// Filled with the in-frame `execfn` pointer by the stack builder.
    pub execfn: u64,
    /// Filled with the in-frame random-byte pointer by the stack builder.
    pub random: u64,
}

/// One auxiliary-vector pair supplied by the ABI profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxvPair {
    pub tag: u64,
    pub value: u64,
}

/// ABI adapter supplying auxiliary-vector pairs for one stack kind.
#[derive(Clone, Copy, Debug)]
pub struct AuxvProfile {
    /// Number of pairs the profile writes, including any terminator pair.
    pub pairs: usize,
    /// Fill `pairs` with the profile values for `input`.
    pub fill: fn(&AuxvInput, &mut [AuxvPair]),
}

/// Hook registered by the active ABI personality.
pub type AuxvProfileHook = fn(StackKind) -> Option<AuxvProfile>;

static AUXV_PROFILE_HOOK: SpinLock<Option<AuxvProfileHook>> = SpinLock::new(None);

/// Install the ABI auxv-profile hook.
pub fn set_auxv_profile_hook(hook: AuxvProfileHook) {
    *AUXV_PROFILE_HOOK.lock() = Some(hook);
}

/// Whether an auxv-profile hook is currently installed.
pub fn auxv_profile_hook_registered() -> bool {
    AUXV_PROFILE_HOOK.lock().is_some()
}

/// Clear the auxv-profile hook (host tests and teardown).
pub fn clear_auxv_profile_hook() {
    *AUXV_PROFILE_HOOK.lock() = None;
}

/// Resolve the registered profile for `kind`, or `NotSupported`.
pub fn profile_for(kind: StackKind) -> KernelResult<AuxvProfile> {
    let hook = *AUXV_PROFILE_HOOK.lock();
    hook.and_then(|hook| hook(kind))
        .ok_or(KernelError::NotSupported)
}

/// Number of auxv pairs for `kind`; zero without a registered hook so size
/// queries remain neutral estimates for unconfigured profiles.
pub fn pair_count(kind: StackKind) -> usize {
    let hook = *AUXV_PROFILE_HOOK.lock();
    hook.and_then(|hook| hook(kind))
        .map_or(0, |profile| profile.pairs)
}

/// Metadata for a generic initial stack frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackLayout {
    pub table_len: usize,
    pub execfn_offset: Option<usize>,
    pub random_offset: Option<usize>,
    pub strings_end: usize,
    pub total: usize,
    /// Address of `argc`, also the initial stack pointer.
    pub start: u64,
}

/// Materialized initial stack frame.
pub struct StackFrame {
    pub bytes: Vec<u8>,
    pub start: u64,
}

/// Compute the stack layout for the given strings, optional execfn/random
/// areas and auxiliary-vector pair count inside `bottom..top`.
pub fn layout(
    argv: &[String],
    envp: &[String],
    execfn: Option<&str>,
    has_random: bool,
    auxv_pairs: usize,
    top: u64,
    bottom: u64,
) -> Option<StackLayout> {
    // argc + argv pointers + NULL + envp pointers + NULL + auxv pairs.
    let table_len = argv
        .len()
        .checked_add(envp.len())?
        .checked_add(auxv_pairs.checked_mul(2)?)?
        .checked_add(3)?
        .checked_mul(8)?;

    let mut strings = table_len;
    let execfn_offset = if let Some(text) = execfn {
        let offset = strings;
        strings = strings.checked_add(text.len())?.checked_add(1)?;
        Some(offset)
    } else {
        None
    };
    for text in argv.iter().chain(envp.iter()) {
        strings = strings.checked_add(text.len())?.checked_add(1)?;
    }
    let strings_end = strings;
    let random_offset = if has_random {
        let offset = strings;
        strings = strings.checked_add(16)?;
        Some(offset)
    } else {
        None
    };
    let total = strings.checked_add(15)? & !15;

    let total_u64 = u64::try_from(total).ok()?;
    if total_u64 > top.checked_sub(bottom)? {
        return None;
    }
    let start = top.checked_sub(total_u64)?;
    if start < bottom || !start.is_multiple_of(16) {
        return None;
    }
    Some(StackLayout {
        table_len,
        execfn_offset,
        random_offset,
        strings_end,
        total,
        start,
    })
}

/// Size in bytes of the initial stack for the given layout parameters.
pub fn size(
    argv: &[String],
    envp: &[String],
    execfn: Option<&str>,
    has_random: bool,
    auxv_pairs: usize,
    top: u64,
    bottom: u64,
) -> Option<u64> {
    layout(argv, envp, execfn, has_random, auxv_pairs, top, bottom)
        .and_then(|layout| u64::try_from(layout.total).ok())
}

/// Size in bytes using the registered profile pair count for `kind`.
pub fn size_registered(
    kind: StackKind,
    argv: &[String],
    envp: &[String],
    execfn: Option<&str>,
    has_random: bool,
    top: u64,
    bottom: u64,
) -> Option<u64> {
    size(
        argv,
        envp,
        execfn,
        has_random,
        pair_count(kind),
        top,
        bottom,
    )
}

/// Build an initial stack with an explicit profile and image facts.
///
/// The caller-provided `execfn`/`random` fields in `auxv` are replaced with
/// the pointers of the materialized frame before the profile runs.
#[allow(clippy::too_many_arguments)]
pub fn build_with_profile(
    profile: AuxvProfile,
    argv: &[String],
    envp: &[String],
    execfn: Option<&str>,
    random: Option<&[u8; 16]>,
    auxv: AuxvInput,
    top: u64,
    bottom: u64,
) -> KernelResult<StackFrame> {
    let layout = layout(
        argv,
        envp,
        execfn,
        random.is_some(),
        profile.pairs,
        top,
        bottom,
    )
    .ok_or(KernelError::ArgumentListTooLong)?;
    let mut bytes: Vec<u8> = Vec::new();
    bytes
        .try_reserve_exact(layout.total)
        .map_err(|_| KernelError::NoMemory)?;
    bytes.resize(layout.total, 0);

    put_u64(
        &mut bytes,
        0,
        u64::try_from(argv.len()).map_err(|_| KernelError::ArgumentListTooLong)?,
    )?;
    let mut table = 8usize;
    let mut strings = layout.table_len;

    if let (Some(text), Some(offset)) = (execfn, layout.execfn_offset) {
        copy_string(&mut bytes, offset, text)?;
        strings = offset
            .checked_add(text.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(KernelError::ArgumentListTooLong)?;
    }

    for argument in argv {
        let pointer = layout
            .start
            .checked_add(u64::try_from(strings).map_err(|_| KernelError::ArgumentListTooLong)?)
            .ok_or(KernelError::ArgumentListTooLong)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table
            .checked_add(8)
            .ok_or(KernelError::ArgumentListTooLong)?;
        copy_string(&mut bytes, strings, argument)?;
        strings = strings
            .checked_add(argument.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(KernelError::ArgumentListTooLong)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table
        .checked_add(8)
        .ok_or(KernelError::ArgumentListTooLong)?;

    for variable in envp {
        let pointer = layout
            .start
            .checked_add(u64::try_from(strings).map_err(|_| KernelError::ArgumentListTooLong)?)
            .ok_or(KernelError::ArgumentListTooLong)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table
            .checked_add(8)
            .ok_or(KernelError::ArgumentListTooLong)?;
        copy_string(&mut bytes, strings, variable)?;
        strings = strings
            .checked_add(variable.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(KernelError::ArgumentListTooLong)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table
        .checked_add(8)
        .ok_or(KernelError::ArgumentListTooLong)?;

    if strings != layout.strings_end {
        return Err(KernelError::ArgumentListTooLong);
    }
    let random_pointer = match (random, layout.random_offset) {
        (Some(data), Some(offset)) => {
            let random_end = offset
                .checked_add(16)
                .ok_or(KernelError::ArgumentListTooLong)?;
            bytes
                .get_mut(offset..random_end)
                .ok_or(KernelError::ArgumentListTooLong)?
                .copy_from_slice(data);
            layout
                .start
                .checked_add(u64::try_from(offset).map_err(|_| KernelError::ArgumentListTooLong)?)
                .ok_or(KernelError::ArgumentListTooLong)?
        }
        _ => 0,
    };
    let execfn_pointer = match layout.execfn_offset {
        Some(offset) => layout
            .start
            .checked_add(u64::try_from(offset).map_err(|_| KernelError::ArgumentListTooLong)?)
            .ok_or(KernelError::ArgumentListTooLong)?,
        None => 0,
    };

    let facts = AuxvInput {
        page_size: auxv.page_size,
        phdr: auxv.phdr,
        phnum: auxv.phnum,
        base: auxv.base,
        entry: auxv.entry,
        execfn: execfn_pointer,
        random: random_pointer,
    };
    let mut pairs = Vec::new();
    pairs
        .try_reserve_exact(profile.pairs)
        .map_err(|_| KernelError::NoMemory)?;
    pairs.resize(profile.pairs, AuxvPair::default());
    (profile.fill)(&facts, &mut pairs);
    for pair in pairs {
        put_u64(&mut bytes, table, pair.tag)?;
        table = table
            .checked_add(8)
            .ok_or(KernelError::ArgumentListTooLong)?;
        put_u64(&mut bytes, table, pair.value)?;
        table = table
            .checked_add(8)
            .ok_or(KernelError::ArgumentListTooLong)?;
    }

    if table != layout.table_len || !layout.start.is_multiple_of(16) {
        return Err(KernelError::ArgumentListTooLong);
    }
    Ok(StackFrame {
        bytes,
        start: layout.start,
    })
}

/// Build an initial stack using the registered profile for `kind`.
#[allow(clippy::too_many_arguments)]
pub fn build_registered(
    kind: StackKind,
    argv: &[String],
    envp: &[String],
    execfn: Option<&str>,
    random: Option<&[u8; 16]>,
    auxv: AuxvInput,
    top: u64,
    bottom: u64,
) -> KernelResult<StackFrame> {
    let profile = profile_for(kind)?;
    build_with_profile(profile, argv, envp, execfn, random, auxv, top, bottom)
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> KernelResult<()> {
    let end = offset
        .checked_add(8)
        .ok_or(KernelError::ArgumentListTooLong)?;
    bytes
        .get_mut(offset..end)
        .ok_or(KernelError::ArgumentListTooLong)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn copy_string(bytes: &mut [u8], offset: usize, text: &str) -> KernelResult<()> {
    let end = offset
        .checked_add(text.len())
        .ok_or(KernelError::ArgumentListTooLong)?;
    if end >= bytes.len() {
        return Err(KernelError::ArgumentListTooLong);
    }
    bytes
        .get_mut(offset..end)
        .ok_or(KernelError::ArgumentListTooLong)?
        .copy_from_slice(text.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| String::from(*value)).collect()
    }

    fn read_u64(bytes: &[u8], offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(raw)
    }

    fn neutral_profile(pairs: usize) -> AuxvProfile {
        fn fill(input: &AuxvInput, out: &mut [AuxvPair]) {
            if out.len() == 1 {
                out[0] = AuxvPair {
                    tag: 0,
                    value: input.entry,
                };
            } else if out.len() >= 2 {
                out[0] = AuxvPair {
                    tag: 1,
                    value: input.execfn,
                };
                out[1] = AuxvPair {
                    tag: 2,
                    value: input.random,
                };
                for (index, pair) in out.iter_mut().enumerate().skip(2) {
                    *pair = AuxvPair {
                        tag: 0x100 + index as u64,
                        value: 0,
                    };
                }
            }
        }
        AuxvProfile { pairs, fill }
    }

    #[test]
    fn layout_is_aligned_and_inside_the_window() {
        let argv = strings(&["echo", "hello", "from", "exec"]);
        let envp = strings(&["A=B"]);
        let layout = layout(&argv, &envp, None, false, 1, 0x1000, 0).expect("layout");
        assert!(layout.start.is_multiple_of(16));
        assert_eq!(u64::try_from(layout.total).unwrap(), 0x1000 - layout.start);
    }

    #[test]
    fn frame_contains_argc_argv_envp_pairs_and_strings() {
        let argv = strings(&["echo", "hello", "from", "exec"]);
        let envp = strings(&["A=B", "C=D"]);
        let profile = neutral_profile(3);
        let frame = build_with_profile(
            profile,
            &argv,
            &envp,
            Some("/bin/echo"),
            Some(&[0x5au8; 16]),
            AuxvInput {
                entry: 0x40_0100,
                ..AuxvInput::default()
            },
            0x2000,
            0,
        )
        .expect("stack");
        let bytes = &frame.bytes;

        assert_eq!(read_u64(bytes, 0), 4);
        let mut cursor = 8;
        for expected in &argv {
            let pointer = read_u64(bytes, cursor);
            assert!((0x2000 - bytes.len() as u64..0x2000).contains(&pointer));
            let offset = (pointer - frame.start) as usize;
            let nul = offset
                + bytes[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("NUL");
            assert_eq!(&bytes[offset..nul], expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;
        for expected in &envp {
            let pointer = read_u64(bytes, cursor);
            let offset = (pointer - frame.start) as usize;
            let nul = offset
                + bytes[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("NUL");
            assert_eq!(&bytes[offset..nul], expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;

        // The profile receives in-frame execfn/random pointers.
        let execfn = read_u64(bytes, cursor + 8);
        let offset = (execfn - frame.start) as usize;
        let nul = offset
            + bytes[offset..]
                .iter()
                .position(|byte| *byte == 0)
                .expect("execfn NUL");
        assert_eq!(&bytes[offset..nul], b"/bin/echo");
        let random = read_u64(bytes, cursor + 24);
        let offset = (random - frame.start) as usize;
        assert_eq!(&bytes[offset..offset + 16], &[0x5au8; 16]);
    }

    #[test]
    fn empty_argv_builds_a_minimal_static_frame() {
        let profile = neutral_profile(1);
        let frame = build_with_profile(
            profile,
            &[],
            &[],
            None,
            None,
            AuxvInput::default(),
            0x1000,
            0,
        )
        .expect("stack");
        assert_eq!(read_u64(&frame.bytes, 0), 0);
        assert_eq!(read_u64(&frame.bytes, 8), 0);
        assert_eq!(read_u64(&frame.bytes, 16), 0);
        assert!(frame.start.is_multiple_of(16));
    }

    #[test]
    fn oversized_stacks_are_rejected() {
        let big = vec![String::from("x").repeat(0x2000)];
        assert_eq!(size(&big, &[], None, false, 1, 0x1000, 0), None);
        assert!(
            build_with_profile(
                neutral_profile(1),
                &big,
                &[],
                None,
                None,
                AuxvInput::default(),
                0x1000,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn size_matches_the_built_frame() {
        let argv = strings(&["a", "bb"]);
        let envp = strings(&["CC=DD"]);
        let profile = neutral_profile(2);
        let frame = build_with_profile(
            profile,
            &argv,
            &envp,
            Some("/bin/a"),
            Some(&[0x11u8; 16]),
            AuxvInput::default(),
            0x2000,
            0,
        )
        .expect("stack");
        assert_eq!(
            size(&argv, &envp, Some("/bin/a"), true, 2, 0x2000, 0),
            Some(frame.bytes.len() as u64)
        );
    }
}
