//! Crate-internal macros.

/// Declare one backend's public type-alias surface.
///
/// Each backend only *names* its instantiations of the generic
/// [`map::HashMap`](crate::map::HashMap) / [`set::HashSet`](crate::set::HashSet)
/// shells; the generic-argument threading lives here once. Each entry is its
/// doc attributes, alias name, and the unprefixed shell type. Categories are the distinct
/// generic shapes: `*_no_lifetime` (owned/consuming, `<K, V, S, A>`), `*_ref`
/// (borrowing, carries `'a`), and `*_extract_if` (threads its `F` after the
/// table type).
macro_rules! declare_backend_aliases {
    (
        table = $Table:ident,
        backend = $backend:literal,
        // map, no lifetime: `<K, V, S, A>` -> `map::Target<K, V, Table<K, V, S, A>>`
        map_no_lifetime { $($(#[$mp_meta:meta])* $mp_alias:ident => $mp_target:ident),* $(,)? },
        // map, borrowing (`'a`): `map::Target<'a, K, V, Table<K, V, S, A>>`
        map_ref { $($(#[$mr_meta:meta])* $mr_alias:ident => $mr_target:ident),* $(,)? },
        // map `ExtractIf`: `<'a, K, V, F, S, A>` -> `map::ExtractIf<'a, K, V, Table<..>, F>`
        map_extract_if { $(#[$mx_meta:meta])* $mx_alias:ident },
        // set, no lifetime: `<T, S, A>` -> `set::Target<T, Table<T, (), S, A>>`
        set_no_lifetime { $($(#[$sp_meta:meta])* $sp_alias:ident => $sp_target:ident),* $(,)? },
        // set, borrowing (`'a`): `set::Target<'a, T, Table<T, (), S, A>>`
        set_ref { $($(#[$sr_meta:meta])* $sr_alias:ident => $sr_target:ident),* $(,)? },
        // set `ExtractIf`: `<'a, T, F, S, A>` -> `set::ExtractIf<'a, T, Table<..>, F>`
        set_extract_if { $(#[$sx_meta:meta])* $sx_alias:ident },
    ) => {
        $(
            #[doc = concat!("[`", stringify!($mp_target), "`](crate::hash_map::", stringify!($mp_target), ") backed by ", $backend, ".")]
            #[doc = ""]
            $(#[$mp_meta])*
            pub type $mp_alias<
                K,
                V,
                S = $crate::DefaultHashBuilder,
                A = allocator_api2::alloc::Global,
            > = $crate::map::$mp_target<K, V, $Table<K, V, S, A>>;
        )*
        $(
            #[doc = concat!("[`", stringify!($mr_target), "`](crate::hash_map::", stringify!($mr_target), ") backed by ", $backend, ".")]
            #[doc = ""]
            $(#[$mr_meta])*
            pub type $mr_alias<
                'a,
                K,
                V,
                S = $crate::DefaultHashBuilder,
                A = allocator_api2::alloc::Global,
            > = $crate::map::$mr_target<'a, K, V, $Table<K, V, S, A>>;
        )*
        #[doc = concat!("[`ExtractIf`](crate::hash_map::ExtractIf) backed by ", $backend, ".")]
        #[doc = ""]
        $(#[$mx_meta])*
        pub type $mx_alias<
            'a,
            K,
            V,
            F,
            S = $crate::DefaultHashBuilder,
            A = allocator_api2::alloc::Global,
        > = $crate::map::ExtractIf<'a, K, V, $Table<K, V, S, A>, F>;
        $(
            #[doc = concat!("[`", stringify!($sp_target), "`](crate::hash_set::", stringify!($sp_target), ") backed by ", $backend, ".")]
            #[doc = ""]
            $(#[$sp_meta])*
            pub type $sp_alias<
                T,
                S = $crate::DefaultHashBuilder,
                A = allocator_api2::alloc::Global,
            > = $crate::set::$sp_target<T, $Table<T, (), S, A>>;
        )*
        $(
            #[doc = concat!("[`", stringify!($sr_target), "`](crate::hash_set::", stringify!($sr_target), ") backed by ", $backend, ".")]
            #[doc = ""]
            $(#[$sr_meta])*
            pub type $sr_alias<
                'a,
                T,
                S = $crate::DefaultHashBuilder,
                A = allocator_api2::alloc::Global,
            > = $crate::set::$sr_target<'a, T, $Table<T, (), S, A>>;
        )*
        #[doc = concat!("[`ExtractIf`](crate::hash_set::ExtractIf) backed by ", $backend, ".")]
        #[doc = ""]
        $(#[$sx_meta])*
        pub type $sx_alias<
            'a,
            T,
            F,
            S = $crate::DefaultHashBuilder,
            A = allocator_api2::alloc::Global,
        > = $crate::set::ExtractIf<'a, T, $Table<T, (), S, A>, F>;
    };
}

pub(crate) use declare_backend_aliases;

/// Emit each keyed method as three functions: the body in a forced-inline
/// `$in_place`, that body behind a call in `$by_call`, and the public method,
/// forced inline, picking between them by
/// [`TableBackend::LOOKUP_IN_CALLER`](crate::map::TableBackend::LOOKUP_IN_CALLER).
/// The choice is settled once the backend is known: the body in the caller,
/// or one call. A `<Q>` parameter gets `Q: Hash + Equivalent<$Key> + ?Sized`.
macro_rules! keyed_methods {
    (key = $Key:ident; $($methods:tt)*) => {
        $crate::macros::keyed_methods!(@munch $Key; $($methods)*);
    };
    (@munch $Key:ident;) => {};
    (
        @munch $Key:ident;
        $(#[$attr:meta])*
        $vis:vis fn $name:ident $(<$Q:ident>)? (&mut $self:ident, $arg:ident: $aty:ty) -> $ret:ty
        => $in_place:ident, $by_call:ident $body:block
        $($rest:tt)*
    ) => {
        $crate::macros::keyed_methods!(
            @emit $Key [&mut $self] $self, $(#[$attr])* $vis $name $(<$Q>)?
            ($arg: $aty) -> $ret, $in_place, $by_call $body
        );
        $crate::macros::keyed_methods!(@munch $Key; $($rest)*);
    };
    (
        @munch $Key:ident;
        $(#[$attr:meta])*
        $vis:vis fn $name:ident $(<$Q:ident>)? (&$self:ident, $arg:ident: $aty:ty) -> $ret:ty
        => $in_place:ident, $by_call:ident $body:block
        $($rest:tt)*
    ) => {
        $crate::macros::keyed_methods!(
            @emit $Key [&$self] $self, $(#[$attr])* $vis $name $(<$Q>)?
            ($arg: $aty) -> $ret, $in_place, $by_call $body
        );
        $crate::macros::keyed_methods!(@munch $Key; $($rest)*);
    };
    (
        @emit $Key:ident [$($recv:tt)+] $self:ident, $(#[$attr:meta])* $vis:vis $name:ident
        $(<$Q:ident>)? ($arg:ident: $aty:ty) -> $ret:ty, $in_place:ident, $by_call:ident
        $body:block
    ) => {
        $(#[$attr])*
        #[inline(always)]
        $vis fn $name $(<$Q>)? ($($recv)+, $arg: $aty) -> $ret
        $(where $Q: Hash + Equivalent<$Key> + ?Sized)?
        {
            if P::LOOKUP_IN_CALLER {
                $self.$in_place($arg)
            } else {
                $self.$by_call($arg)
            }
        }

        #[inline(always)]
        fn $in_place $(<$Q>)? ($($recv)+, $arg: $aty) -> $ret
        $(where $Q: Hash + Equivalent<$Key> + ?Sized)?
        $body

        fn $by_call $(<$Q>)? ($($recv)+, $arg: $aty) -> $ret
        $(where $Q: Hash + Equivalent<$Key> + ?Sized)?
        {
            $self.$in_place($arg)
        }
    };
}

pub(crate) use keyed_methods;
