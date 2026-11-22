// SPDX-License-Identifier: GPL-2.0
// kernel crate stand-in for the cmdline userspace harness (test-only).
// Mirrors the REAL surface of rust/kernel/alloc: Vec<T, A: Allocator> and
// Box<T, A: Allocator> are two-parameter structures (kvec.rs:133,
// kbox.rs:139), KVec/KBox are the Kmalloc aliases (kvec.rs:155). Keeping the
// same arity here is what makes a single-parameter mistake fail in the
// smoke instead of in the gate-B build.
#![allow(
    dead_code,
    missing_docs,
    unreachable_pub,
    non_snake_case,
    unsafe_op_in_unsafe_fn,
    non_ascii_idents
)]

pub mod bindings {
    /// PAGE_SIZE as bindgen generates it for x86_64 (usize, unsigned long).
    pub const PAGE_SIZE: usize = 4096;
}

pub mod alloc {
    pub mod flags {
        #[derive(Clone, Copy)]
        pub struct Flags(u32);
        pub const GFP_KERNEL: Flags = Flags(0);
    }

    pub mod allocator {
        pub trait Allocator {}
        pub struct Kmalloc;
        impl Allocator for Kmalloc {}
        pub struct Vmalloc;
        impl Allocator for Vmalloc {}
        pub struct KVmalloc;
        impl Allocator for KVmalloc {}
    }

    /// Indicates an allocation error.
    pub struct AllocError;

    pub struct Box<T, A: allocator::Allocator> {
        inner: std::boxed::Box<T>,
        _m: core::marker::PhantomData<A>,
    }

    impl<T, A: allocator::Allocator> Box<T, A> {
        pub fn new(x: T, _flags: flags::Flags) -> Result<Self, AllocError> {
            Ok(Self {
                inner: std::boxed::Box::new(x),
                _m: core::marker::PhantomData,
            })
        }
        pub unsafe fn from_raw(raw: *mut T) -> Self {
            Self {
                inner: unsafe { std::boxed::Box::from_raw(raw) },
                _m: core::marker::PhantomData,
            }
        }
        pub fn into_raw(b: Self) -> *mut T {
            std::boxed::Box::into_raw(b.inner)
        }
    }

    pub type KBox<T> = Box<T, allocator::Kmalloc>;

    pub struct Vec<T, A: allocator::Allocator> {
        inner: std::vec::Vec<T>,
        _m: core::marker::PhantomData<A>,
    }

    impl<T, A: allocator::Allocator> Vec<T, A> {
        pub const fn new() -> Self {
            Self {
                inner: std::vec::Vec::new(),
                _m: core::marker::PhantomData,
            }
        }
        pub fn push(&mut self, v: T, _flags: flags::Flags) -> Result<(), AllocError> {
            self.inner.push(v);
            Ok(())
        }
    }

    pub type KVec<T> = Vec<T, allocator::Kmalloc>;

    impl<T, A: allocator::Allocator> core::ops::Deref for Vec<T, A> {
        type Target = [T];
        fn deref(&self) -> &[T] {
            &self.inner
        }
    }

    impl<T, A: allocator::Allocator> core::ops::Index<usize> for Vec<T, A> {
        type Output = T;
        fn index(&self, i: usize) -> &T {
            &self.inner[i]
        }
    }

    impl<T, A: allocator::Allocator> core::ops::IndexMut<usize> for Vec<T, A> {
        fn index_mut(&mut self, i: usize) -> &mut T {
            &mut self.inner[i]
        }
    }

    impl<'a, T, A: allocator::Allocator> IntoIterator for &'a mut Vec<T, A> {
        type Item = &'a mut T;
        type IntoIter = std::slice::IterMut<'a, T>;
        fn into_iter(self) -> Self::IntoIter {
            self.inner.iter_mut()
        }
    }
}
