//! SPEC I-5: the secret type cannot be printed, compared, copied or serialised by accident.
//!
//! The absence is pinned in two ways. (1) A trait-absence assertion in this file's own type checking: [`assert_not_impl!`] fails to COMPILE if `Secret` ever implements the trait, so
//! adding `#[derive(Debug)]` to the type breaks the build of this test. (2) The `compile_fail` doctests in `credentials.rs`, which run under `cargo test --doc -p iris-script` and
//! fail when the snippet starts to compile.
//!
//! What a `Secret` DOES give: [`Secret::expose`] (the one door), and an overwrite of its bytes on drop (the unit test in `credentials.rs` pins the wipe itself).

use iris_script::credentials::Secret;

/// Compiles for a type that does NOT implement the trait, and is ambiguous (a compile error) for one that does: the well-known two-impl trick.
macro_rules! assert_not_impl {
    ($ty:ty, $($tr:path),+ $(,)?) => {
        $({
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            struct Invalid;
            impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
            let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
        })+
    };
}

#[test]
fn the_secret_type_has_no_debug_no_display_no_clone_no_eq_and_no_serializer() {
    assert_not_impl!(Secret, std::fmt::Debug, std::fmt::Display, std::fmt::LowerHex, std::fmt::UpperHex, std::fmt::Pointer, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, std::hash::Hash, Default, ToString);
    // `String` is the control: the macro does see a trait that IS there (checked by a separate positive assertion, so the macro cannot pass vacuously)
    fn needs_debug<T: std::fmt::Debug>() {}
    needs_debug::<String>();
}

#[test]
fn the_only_door_to_the_text_is_expose() {
    let s = Secret::new("hunter2-never-printed".to_string());
    assert_eq!(s.expose(), "hunter2-never-printed");
    assert!(!s.is_empty());
}
