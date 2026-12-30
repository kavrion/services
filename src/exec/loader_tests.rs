//! Host tests for neutral loader planning, image materialization facts and
//! dynamic-stack bounds.
//!
//! Linux ELF interpreter, auxv and SysV stack contract tests live in
//! `abi-linux`; these tests use the neutral service format hook and profile.

use super::test_support;
use super::test_support::{
    RX_OFFSET, Segment, build_image, parsed_image, segment, static_pie_image,
};
use super::*;
use crate::dynamic::{self, AuxvInput, InterpPlan};
use crate::user::{
    USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT, USER_HIGH_MMAP_FLOOR,
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_SIZE, USER_HIGH_STACK_TOP, USER_STACK_BOTTOM,
};
use alloc::string::String;
use kernel_core::arch::USER_BASE;
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_libs::elf::{EHDR_SIZE, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};

fn auxv() -> AuxvInput {
    AuxvInput {
        page_size: 4096,
        phdr: 0x0040_0040,
        phnum: 4,
        base: USER_HIGH_BASE,
        entry: 0x0040_0100,
        execfn: 0,
        random: 0,
    }
}

#[test]
fn et_dyn_is_biased_to_user_base() {
    let image = build_image(
        ET_DYN,
        0x2000,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0x2000, 0x100)],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("plan");

    assert_eq!(plan.bias, USER_BASE - 0x2000);
    assert_eq!(plan.entry, USER_BASE);
    assert_eq!(plan.brk, USER_BASE + 0x1000);
    assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
    assert_eq!(plan.phnum, 1);
    assert!(!plan.high);
    assert_eq!(info.interpreter, None);
}

#[test]
fn et_dyn_prefers_the_low_window_when_it_fits() {
    let size = 2 * 1024 * 1024;
    let image = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: size,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("low plan");

    assert!(!plan.high);
    assert_eq!(plan.bias, USER_BASE);
    assert_eq!(plan.entry, USER_BASE + 0x1000);
    assert_eq!(plan.brk, USER_BASE + size);
    assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
}

#[test]
fn large_et_dyn_is_biased_to_the_high_main_window() {
    // 6 MiB does not fit in the 4 MiB PIE low window but fits the 256 MiB high
    // main window; the break must stay at USER_BASE for malloc/brk.
    let image = build_image(
        ET_DYN,
        0x2000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: 6 * 1024 * 1024,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("high plan");

    assert!(plan.high);
    assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
    assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x2000);
    assert!(plan.entry >= USER_HIGH_MAIN_BASE);
    assert!(plan.entry < USER_HIGH_MAIN_LIMIT);
    assert_eq!(plan.brk, USER_BASE);
    assert_eq!(plan.phdr, USER_HIGH_MAIN_BASE + EHDR_SIZE as u64);
    assert_eq!(plan.phnum, 1);
    assert_eq!(
        USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE,
        256 * 1024 * 1024
    );
    assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);
}

#[test]
fn large_fixed_exec_fits_the_extended_low_window() {
    // GCC's cc1 is a ~54 MiB fixed-address image with an interpreter; it must
    // be planned at its linked low addresses instead of being rejected.
    const IMAGE_BYTES: u64 = 54 * 1024 * 1024;
    let image = build_image(
        ET_EXEC,
        USER_BASE + 0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: USER_BASE,
            filesz: 0x1000,
            memsz: IMAGE_BYTES,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("large ET_EXEC plan");

    assert!(!plan.high);
    assert_eq!(plan.bias, 0);
    assert_eq!(plan.entry, USER_BASE + 0x1000);
    assert_eq!(
        plan.brk,
        crate::user::page_align_up(USER_BASE + IMAGE_BYTES).expect("aligned break")
    );
    assert!(plan.brk <= USER_STACK_BOTTOM);
}

#[test]
fn large_et_dyn_bss_fits_the_high_main_window() {
    const BSS_BYTES: u64 = 64 * 1024 * 1024 + 0x1000;
    let image = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_W,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: BSS_BYTES,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("64 MiB PIE plan");

    assert!(plan.high);
    assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
    assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x1000);
    assert_eq!(plan.brk, USER_BASE);
    assert!(plan.bias + BSS_BYTES <= USER_HIGH_MAIN_LIMIT);
}

#[test]
fn high_main_window_is_enforced() {
    let window = USER_HIGH_MAIN_LIMIT - USER_HIGH_MAIN_BASE;
    let fits = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: window,
        }],
        0x1000,
    );
    let info = parsed_image(&fits).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("window edge");
    assert!(plan.high);
    assert_eq!(plan.brk, USER_BASE);

    let too_big = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: window + 0x1000,
        }],
        0x1000,
    );
    let info = parsed_image(&too_big).expect("info");
    assert!(dynamic::plan_main_image(&info).is_none());
}

#[test]
fn et_exec_bias_is_zero_and_the_window_is_enforced() {
    let image = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("plan");
    assert_eq!(plan.bias, 0);
    assert_eq!(plan.entry, USER_BASE);
    assert!(!plan.high);

    for start in [USER_BASE - 0x1000, USER_STACK_BOTTOM] {
        let image = build_image(
            ET_EXEC,
            start,
            &[segment(PT_LOAD, PF_R | PF_X, 0, start, 0x100)],
            0x1000,
        );
        let info = parsed_image(&image).expect("info");
        assert!(dynamic::plan_main_image(&info).is_none());
    }
}

#[test]
fn at_phdr_requires_a_readable_covering_segment_and_wx_is_rejected() {
    let execute_only = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_X, 0, USER_BASE, 0x200)],
        0x1000,
    );
    let info = parsed_image(&execute_only).expect("info");
    assert!(dynamic::plan_main_image(&info).is_none());

    let rwx = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_W | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    let info = parsed_image(&rwx).expect("info");
    assert!(dynamic::plan_main_image(&info).is_none());

    let normal = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    let mut info = parsed_image(&normal).expect("info");
    info.executable_stack = true;
    assert!(dynamic::plan_main_image(&info).is_none());
}

#[test]
fn interpreter_plan_enforces_type_floor_and_no_nested_interp() {
    let image = build_image(
        ET_DYN,
        0,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_interp_image(&info).expect("plan");
    assert_eq!(plan.bias, USER_HIGH_BASE);
    assert_eq!(plan.entry, USER_HIGH_BASE);
    assert_eq!(
        dynamic::MAX_INTERP_BYTES,
        USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE
    );

    let too_big = build_image(
        ET_DYN,
        0,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x100,
            memsz: dynamic::MAX_INTERP_BYTES + 1,
        }],
        0x1000,
    );
    let info = parsed_image(&too_big).expect("info");
    assert!(dynamic::plan_interp_image(&info).is_none());

    let exec = build_image(
        ET_EXEC,
        0,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
        0x1000,
    );
    let info = parsed_image(&exec).expect("info");
    assert!(dynamic::plan_interp_image(&info).is_none());

    let mut nested = parsed_image(&image).expect("info");
    nested.interpreter = Some(String::from("/interp"));
    assert!(dynamic::plan_interp_image(&nested).is_none());
}

#[test]
fn dynamic_stack_rejects_more_than_eight_mebibytes() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let too_big = [String::from("x").repeat(USER_HIGH_STACK_SIZE as usize)];
    assert!(dynamic::stack_size(&too_big, &[], "/bin/big").is_none());
    assert!(dynamic::build_stack(&too_big, &[], "/bin/big", &auxv(), &[0u8; 16]).is_err());
}

// Static PIE (`ET_DYN` without an interpreter) support.

#[test]
fn bias_loader_selection_covers_fixed_dynamic_and_static_pie() {
    let exec = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    let exec_info = parsed_image(&exec).expect("info");
    assert!(!needs_bias_loader(&exec_info, false));
    assert!(needs_bias_loader(&exec_info, true));

    let pie = static_pie_image();
    let pie_info = parsed_image(&pie).expect("info");
    assert_eq!(pie_info.interpreter, None);
    assert!(needs_bias_loader(&pie_info, false));
}

#[test]
fn static_pie_plan_uses_bias_entry_and_main_phdr() {
    let image = static_pie_image();
    let info = parsed_image(&image).expect("info");
    assert_eq!(info.interpreter, None);
    let plan = dynamic::plan_main_image(&info).expect("static pie plan");

    assert_eq!(plan.bias, USER_BASE);
    assert_eq!(plan.entry, USER_BASE + RX_OFFSET as u64);
    assert_eq!(plan.brk, USER_BASE + 0x5000);
    assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
    assert_eq!(plan.phnum, 6);
    assert!(!plan.high);

    let values = auxv_for(&plan, None);
    assert_eq!(values.phdr, plan.phdr);
    assert_eq!(values.phnum, 6);
    assert_eq!(values.base, 0);
    assert_eq!(values.entry, plan.entry);
}

#[test]
fn auxv_input_is_validated_against_the_high_stack_window() {
    let argv = [String::from("ldconfig")];
    let envp = [String::from("PATH=/usr/bin")];
    let values = auxv();
    assert!(
        crate::exec::stack::size(
            &argv,
            &envp,
            Some("/usr/bin/ldconfig"),
            true,
            2,
            USER_HIGH_STACK_TOP,
            USER_HIGH_STACK_BOTTOM,
        )
        .is_some()
    );
    assert_eq!(values.phdr, 0x0040_0040);
}

#[test]
fn large_static_pie_uses_high_window_with_zero_base() {
    let image = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: 6 * 1024 * 1024,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    assert_eq!(info.interpreter, None);
    let plan = dynamic::plan_main_image(&info).expect("high static pie plan");

    assert!(plan.high);
    assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
    assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x1000);
    assert_eq!(plan.brk, USER_BASE);
    let values = auxv_for(&plan, None);
    assert_eq!(values.base, 0);
    assert_eq!(values.entry, plan.entry);
    assert_eq!(values.phdr, plan.phdr);
}

#[test]
fn auxv_input_keeps_interpreter_base() {
    let image = build_image(
        ET_DYN,
        0x1000,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0x1000, 0x100)],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("dynamic main plan");
    let interp = InterpPlan {
        bias: USER_HIGH_BASE,
        entry: USER_HIGH_BASE,
    };
    let values = auxv_for(&plan, Some(&interp));
    assert_eq!(values.base, USER_HIGH_BASE);
    assert_eq!(values.phdr, plan.phdr);
    assert_eq!(values.entry, plan.entry);
    assert_eq!(values.phnum, plan.phnum);
}

#[test]
fn main_image_aslr_slide_stays_in_low_window() {
    let image = static_pie_image();
    let info = parsed_image(&image).expect("info");
    let base = dynamic::plan_main_image_aslr(&info, 0).expect("base plan");
    let slid = dynamic::plan_main_image_aslr(&info, 1).expect("slid plan");
    assert_eq!(base.bias, USER_BASE);
    assert_eq!(slid.bias, base.bias + 4096);
    assert_eq!(slid.entry, base.entry + 4096);
    assert_eq!(slid.phdr, base.phdr + 4096);
    assert_eq!(slid.brk, base.brk + 4096);
    assert!(!slid.high);
    let high_entropy = dynamic::plan_main_image_aslr(&info, u64::MAX).expect("high entropy plan");
    assert!(high_entropy.bias >= USER_BASE);
    assert!(high_entropy.brk <= crate::user::USER_LOW_DYN_LIMIT);
    assert_eq!(high_entropy.brk % 4096, 0);
}

#[test]
fn high_main_aslr_slide_stays_in_high_window() {
    let image = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: 6 * 1024 * 1024,
        }],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let base = dynamic::plan_main_image_aslr(&info, 0).expect("base plan");
    let slid = dynamic::plan_main_image_aslr(&info, 5).expect("slid plan");
    assert!(base.high && slid.high);
    assert_eq!(slid.bias, base.bias + 5 * 4096);
    assert_eq!(slid.entry, base.entry + 5 * 4096);
    assert_eq!(slid.brk, USER_BASE);
    assert!(slid.entry >= USER_HIGH_MAIN_BASE && slid.entry < USER_HIGH_MAIN_LIMIT);
    assert!(slid.bias >= USER_HIGH_MAIN_BASE);
}

#[test]
fn interpreter_aslr_slide_stays_in_window() {
    let image = build_image(
        ET_DYN,
        0x1000,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0x1000, 0x100)],
        0x1000,
    );
    let info = parsed_image(&image).expect("info");
    let base = dynamic::plan_interp_image_aslr(&info, 0).expect("base plan");
    let slid = dynamic::plan_interp_image_aslr(&info, 1).expect("slid plan");
    assert_eq!(slid.bias, base.bias + 4096);
    assert_eq!(slid.entry, base.entry + 4096);
    assert!(slid.bias <= USER_HIGH_BASE);
    assert!(slid.entry >= USER_HIGH_BASE && slid.entry < USER_HIGH_INTERP_LIMIT);
}

#[test]
fn dynamic_stack_top_can_be_randomized_within_reserve() {
    let image = static_pie_image();
    let info = parsed_image(&image).expect("info");
    let plan = dynamic::plan_main_image(&info).expect("plan");
    let values = auxv_for(&plan, None);
    let argv = [String::from("prog")];
    let envp = [String::from("PATH=/usr/bin")];
    let base =
        dynamic::build_stack(&argv, &envp, "/bin/prog", &values, &[0x22; 16]).expect("base stack");
    let top = USER_HIGH_STACK_TOP - 17 * 4096;
    let slid = dynamic::build_stack_with_top(&argv, &envp, "/bin/prog", &values, &[0x22; 16], top)
        .expect("slid stack");
    assert_eq!(slid.start, base.start - 17 * 4096);
    assert!(slid.start >= USER_HIGH_STACK_BOTTOM);
    assert!(
        dynamic::build_stack_with_top(
            &argv,
            &envp,
            "/bin/prog",
            &values,
            &[0x22; 16],
            USER_HIGH_STACK_BOTTOM - 4096,
        )
        .is_err()
    );
}
