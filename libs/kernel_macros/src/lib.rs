use proc_macro::TokenStream;
use syn::{Fields, Index, ItemTrait, Member, TraitItem};
use proc_macro2::Span;
use quote::{format_ident, quote};
use std::collections::BTreeSet;
use syn::{
    Attribute, Data, DeriveInput, Error, FnArg, GenericParam, Generics, ImplItemFn, ItemFn, Pat,
    ReturnType, Signature, Token, Type, WhereClause, WherePredicate, parse2,
    parse_macro_input, parse_quote, visit,
};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::visit::Visit;

#[proc_macro_derive(ProtocolType)]
pub fn derive_protocol_type(input: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let repr: Vec<_> = input.attrs.iter().filter(|a| a.path().is_ident("repr")).collect();
    if repr.is_empty() {
        return Error::new_spanned(name, "protocol types require an explicit repr").into_compile_error().into();
    }
    let mut schema = quote!(::kernel_api::protocol::Schema::of::<Self>().name(stringify!(#(#repr)*)));
    let mut fields = Vec::new();
    match &input.data {
        Data::Struct(data) => fields.push((None, &data.fields)),
        Data::Enum(data) => {
            let simple = data.variants.iter().all(|v| matches!(v.fields, Fields::Unit));
            for variant in &data.variants {
                let tag = &variant.ident;
                if simple {
                    schema.extend(quote!(.name(stringify!(#tag))));
                    schema.extend(quote!(.number(Self::#tag as u128)));
                } else if variant.discriminant.is_some() {
                    return Error::new_spanned(variant, "explicit tags on data variants are unsupported")
                        .into_compile_error().into();
                }
                if !simple {
                    fields.push((Some(tag), &variant.fields));
                }
            }
        }
        Data::Union(_) => return Error::new_spanned(name, "protocol unions are unsupported").into_compile_error().into(),
    }
    for (variant, members) in fields {
        if let Some(tag) = variant {
            schema.extend(quote!(.name(stringify!(#tag))));
        }
        let count = members.len();
        schema.extend(quote!(.number(#count as u128)));
        for (index, field) in members.iter().enumerate() {
            let key = field.ident.clone().map(Member::Named).unwrap_or_else(|| Member::Unnamed(Index::from(index)));
            let ty = &field.ty;
            schema.extend(quote!(.name(stringify!(#key)).field::<#ty>()));
            if variant.is_none() {
                schema.extend(quote!(.number(::core::mem::offset_of!(Self, #key) as u128)));
            }
        }
    }
    for param in input.generics.type_params_mut() {
        param.bounds.push(parse_quote!(::kernel_api::protocol::ProtocolType));
    }
    let (params, args, predicates) = input.generics.split_for_impl();
    quote! {
        unsafe impl #params ::kernel_api::protocol::ProtocolType for #name #args #predicates {
            const SCHEMA: ::kernel_api::protocol::Schema = #schema;
        }
    }.into()
}

#[proc_macro_attribute]
pub fn protocol(_: TokenStream, item: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(item as ItemTrait);
    let name = &input.ident;
    let vis = &input.vis;
    let stem = name.to_string();
    let client = format_ident!("{}Client", stem.strip_suffix("Protocol").unwrap_or(&stem));
    let table = format_ident!("{}VTable", name);
    let mut slots = Vec::new();
    let mut callbacks = Vec::new();
    let mut entries = Vec::new();
    let mut methods = Vec::new();
    let mut schema = quote!(::kernel_api::protocol::Schema::of::<#table>()
        .name(concat!(module_path!(), "::", stringify!(#name)))
        .name("extern C ProtocolReceiver"));
    if !input.generics.params.is_empty() || !input.supertraits.is_empty() || input.unsafety.is_some() {
        return Error::new_spanned(name, "expected a concrete protocol").into_compile_error().into();
    }
    for item in &mut input.items {
        let TraitItem::Fn(method) = item else {
            return Error::new_spanned(item, "expected a protocol method").into_compile_error().into();
        };
        let sig = &method.sig;
        if !sig.generics.params.is_empty() || sig.unsafety.is_some() || sig.abi.is_some()
            || sig.variadic.is_some() || sig.constness.is_some() || sig.generics.where_clause.is_some()
        {
            return Error::new_spanned(sig, "expected a concrete fn or async fn signature").into_compile_error().into();
        }
        if !sig.receiver().is_some_and(|r| r.reference.is_some() && r.mutability.is_none() && r.colon_token.is_none()) {
            return Error::new_spanned(sig, "protocol methods require &self").into_compile_error().into();
        }
        let slot = &sig.ident;
        let mode = sig.asyncness;
        let ReturnType::Type(_, result) = &sig.output else {
            return Error::new_spanned(sig, "expected Result<T, KernelError>").into_compile_error().into();
        };
        let mut args = Vec::new();
        let mut types = Vec::new();
        let count = sig.inputs.len() - 1;
        schema.extend(quote!(.name(stringify!(#mode fn #slot)).number(#count as u128)));
        for input in sig.inputs.iter().skip(1) {
            let FnArg::Typed(arg) = input else { unreachable!() };
            let Pat::Ident(ident) = arg.pat.as_ref() else {
                return Error::new_spanned(arg, "expected a named argument").into_compile_error().into();
            };
            let mut ty = *arg.ty.clone();
            let arg_name = &ident.ident;
            args.push(arg_name);
            schema.extend(quote!(.name(stringify!(#arg_name)).field::<#ty>()));
            if let Type::Reference(reference) = &mut ty {
                if reference.lifetime.is_some() {
                    return Error::new_spanned(reference, "use an elided protocol argument lifetime")
                        .into_compile_error().into();
                }
                reference.lifetime = Some(parse_quote!('__call));
            }
            types.push(ty);
        }
        schema.extend(quote!(.field::<#result>()));
        let invoke = quote!(<__Provider as #name>::#slot(__provider, #(#args),*));
        let (abi, body, wait) = if mode.is_some() {
            (
                quote!(::kernel_api::async_ffi::AbiFuture<'__call, #result>),
                quote!(::kernel_api::async_ffi::FutureExt::into_abi(#invoke)),
                quote!(.await),
            )
        } else {
            (quote!(#result), invoke, quote!())
        };
        slots.push(quote! {
            #slot: for<'__call> unsafe extern "C" fn(
                &'__call ::kernel_api::device::ProtocolReceiver, #(#types),*
            ) -> #abi
        });
        callbacks.push(quote! {
            unsafe extern "C" fn #slot<'__call, __Provider: #name + Sync + 'static>(
                __receiver: &'__call ::kernel_api::device::ProtocolReceiver, #(#args: #types),*
            ) -> #abi {
                let __provider = unsafe { __receiver.get::<__Provider>() };
                #body
            }
        });
        entries.push(quote!(#slot: #table::#slot::<__Provider>));
        methods.push(quote! {
            #sig {
                let __guard = self.0.acquire()?;
                let (__receiver, __table) = __guard.parts();
                unsafe { (__table.#slot)(__receiver, #(#args),*) } #wait
            }
        });
        if mode.is_some() {
            let output = parse_quote!(-> impl ::core::future::Future<Output = #result> + Send);
            method.sig.asyncness = None;
            method.sig.output = output;
            if let Some(default) = method.default.take() {
                method.default = Some(parse_quote!({ async move #default }));
            }
        }
    }
    quote! {
        #input

        #[derive(Clone)]
        #vis struct #client(::kernel_api::device::ProtocolHandle<Self>);

        impl ::core::ops::Deref for #client {
            type Target = ::kernel_api::device::ProtocolHandle<Self>;

            fn deref(&self) -> &Self::Target { &self.0 }
        }

        impl ::core::convert::From<::kernel_api::device::ProtocolHandle<Self>> for #client {
            fn from(handle: ::kernel_api::device::ProtocolHandle<Self>) -> Self { Self(handle) }
        }

        impl #name for #client { #(#methods)* }

        const _: () = {
            #[repr(C)]
            #vis struct #table { #(#slots,)* }

            impl #table { #(#callbacks)* }

            unsafe impl ::kernel_api::device::Protocol for #client {
                type VTable = #table;
                const ID: ::kernel_api::device::ProtocolId = ::kernel_api::device::ProtocolId(#schema.0);
            }

            unsafe impl<__Provider: #name + Sync + 'static> ::kernel_api::device::ProtocolProvider<__Provider> for #client {
                const TABLE: &'static #table = &#table { #(#entries,)* };
            }
        };
    }.into()
}

#[derive(Default)]
struct GenericUseCollector {
    idents: BTreeSet<String>,
    lifetimes: BTreeSet<String>,
}

impl GenericUseCollector {
    fn contains(&self, param: &GenericParam) -> bool {
        match param {
            GenericParam::Type(param) => self.idents.contains(&param.ident.to_string()),
            GenericParam::Const(param) => self.idents.contains(&param.ident.to_string()),
            GenericParam::Lifetime(param) => self.lifetimes.contains(&param.lifetime.ident.to_string()),
        }
    }
}

impl<'ast> Visit<'ast> for GenericUseCollector {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node.leading_colon.is_none() && let Some(first) = node.segments.first() {
            self.idents.insert(first.ident.to_string());
        }
        visit::visit_path(self, node);
    }

    fn visit_lifetime(&mut self, node: &'ast syn::Lifetime) {
        self.lifetimes.insert(node.ident.to_string());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestViewKind {
    Shared,
    Mutable,
    Into,
}

struct RequestViewSpec {
    kind: RequestViewKind,
    source: Type,
    target: Type,
    where_clause: Option<WhereClause>,
}

struct RequestViewArgs {
    source: Type,
    target: Type,
    where_clause: Option<WhereClause>,
}

impl Parse for RequestViewArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let source = input.parse()?;
        input.parse::<Token![=>]>().map_err(|_| {
            input.error("expected `=>` between request view source and target types")
        })?;
        let target = input.parse()?;
        let where_clause = if input.peek(Token![where]) {
            Some(input.parse()?)
        } else {
            None
        };

        if !input.is_empty() {
            return Err(input.error("unexpected tokens after request view declaration"));
        }

        Ok(Self {
            source,
            target,
            where_clause,
        })
    }
}

fn request_view_attrs(attrs: &[Attribute]) -> syn::Result<Vec<RequestViewSpec>> {
    let mut specs = Vec::new();

    for attr in attrs {
        let kind = if attr.path().is_ident("request_view") {
            RequestViewKind::Shared
        } else if attr.path().is_ident("request_view_mut") {
            RequestViewKind::Mutable
        } else if attr.path().is_ident("request_into") {
            RequestViewKind::Into
        } else {
            continue;
        };

        let args = attr.parse_args::<RequestViewArgs>()?;
        specs.push(RequestViewSpec {
            kind,
            source: args.source,
            target: args.target,
            where_clause: args.where_clause,
        });
    }

    Ok(specs)
}

struct ProjectionGenerics {
    base: Generics,
    specialized: Generics,
    source_predicates: Vec<WherePredicate>,
    check_where: WhereClause,
}

impl ProjectionGenerics {
    fn prepare(generics: &Generics, spec: &RequestViewSpec) -> Self {
        let mut base = generics.clone();
        base.params.insert(0, parse_quote!('__request_payload_data));

        let mut used = GenericUseCollector::default();
        used.visit_type(&spec.source);
        used.visit_type(&spec.target);
        let mut check_where = generics.where_clause.clone().unwrap_or_else(|| WhereClause {
            where_token: parse_quote!(where),
            predicates: Punctuated::new(),
        });
        let mut predicates = Vec::new();
        for predicate in &check_where.predicates {
            let mut subject = GenericUseCollector::default();
            match predicate {
                WherePredicate::Lifetime(bound) => subject.visit_lifetime(&bound.lifetime),
                WherePredicate::Type(bound) => subject.visit_type(&bound.bounded_ty),
                _ => {}
            }
            let params: Vec<_> = generics.params.iter().filter(|param| subject.contains(param)).collect();
            predicates.push((params, predicate.clone()));
        }
        if let Some(extra) = &spec.where_clause {
            used.visit_where_clause(extra);
            check_where.predicates.extend(extra.predicates.iter().cloned());
        }

        let mut specialized = base.clone();
        for param in &mut specialized.params {
            match param {
                GenericParam::Type(param) => param.default = None,
                GenericParam::Const(param) => param.default = None,
                GenericParam::Lifetime(_) => {}
            }
        }
        loop {
            let before = (used.idents.len(), used.lifetimes.len());
            for param in &specialized.params {
                if used.contains(param) {
                    used.visit_generic_param(param);
                }
            }
            for (params, predicate) in &predicates {
                if params.is_empty() || params.iter().any(|param| used.contains(param)) {
                    used.visit_where_predicate(predicate);
                }
            }
            if before == (used.idents.len(), used.lifetimes.len()) {
                break;
            }
        }
        specialized.params = specialized.params.into_iter().enumerate()
            .filter_map(|(i, param)| (i == 0 || used.contains(&param)).then_some(param))
            .collect();
        let source_predicates = predicates.into_iter()
            .filter_map(|(params, predicate)| {
                params.iter().all(|param| used.contains(param)).then_some(predicate)
            })
            .chain(spec.where_clause.iter().flat_map(|clause| clause.predicates.iter().cloned()))
            .collect();

        Self { base, specialized, source_predicates, check_where }
    }
}

fn request_view_case_items(
    ident: &syn::Ident,
    generics: &Generics,
    spec: &RequestViewSpec,
    index: usize,
) -> (syn::Ident, proc_macro2::TokenStream) {
    let ProjectionGenerics { base, specialized, source_predicates, check_where } =
        ProjectionGenerics::prepare(generics, spec);
    let (impl_generics_with_data, _, _) = base.split_for_impl();
    let (impl_generics, ty_generics, base_where_clause) = generics.split_for_impl();
    let (source_impl_generics_with_data, _, _) = specialized.split_for_impl();
    let source = &spec.source;
    let target = &spec.target;
    let case_ident = match spec.kind {
        RequestViewKind::Shared => {
            format_ident!("__request_payload_view_case_for_{}_{}", ident, index)
        }
        RequestViewKind::Mutable => {
            format_ident!("__request_payload_view_mut_case_for_{}_{}", ident, index)
        }
        RequestViewKind::Into => unreachable!("request_into is handled separately"),
    };
    let check_ident = match spec.kind {
        RequestViewKind::Shared => {
            format_ident!("__request_payload_view_check_for_{}_{}", ident, index)
        }
        RequestViewKind::Mutable => {
            format_ident!("__request_payload_view_mut_check_for_{}_{}", ident, index)
        }
        RequestViewKind::Into => unreachable!("request_into is handled separately"),
    };

    let (view_bound, check_view_bound, projection_body) = match spec.kind {
        RequestViewKind::Shared => (
            quote! { ::kernel_types::request::RequestPayloadView<'__request_payload_data, #target> },
            quote! { ::kernel_types::request::RequestPayloadView<'__request_payload_data, __RequestViewTarget> },
            quote! {
                let source = unsafe {
                    <#source as ::kernel_types::request::RequestPayload<'__request_payload_data>>::shared_from_raw_parts(parts)
                };
                let target = <#source as ::core::convert::AsRef<#target>>::as_ref(source);
                ::core::option::Option::Some(
                    <#target as ::kernel_types::request::RequestPayload<'__request_payload_data>>::shared_raw_parts(target)
                )
            },
        ),
        RequestViewKind::Mutable => (
            quote! { ::kernel_types::request::RequestPayloadViewMut<'__request_payload_data, #target> },
            quote! { ::kernel_types::request::RequestPayloadViewMut<'__request_payload_data, __RequestViewTarget> },
            quote! {
                let source = unsafe {
                    <#source as ::kernel_types::request::RequestPayload<'__request_payload_data>>::mut_from_raw_parts(parts)
                };
                let target = <#source as ::core::convert::AsMut<#target>>::as_mut(source);
                ::core::option::Option::Some(
                    <#target as ::kernel_types::request::RequestPayload<'__request_payload_data>>::mut_raw_parts(target)
                )
            },
        ),
        RequestViewKind::Into => unreachable!("request_into is handled separately"),
    };

    let items = quote! {
        #[allow(non_camel_case_types)]
        #[doc(hidden)]
        trait #case_ident<'__request_payload_data> {
            unsafe extern "C" fn request_payload_view_case(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> ::core::option::Option<::kernel_types::request::RequestPayloadRawParts>;
        }

        impl #impl_generics_with_data #case_ident<'__request_payload_data> for #ident #ty_generics #base_where_clause {
            #[inline]
            default unsafe extern "C" fn request_payload_view_case(
                _target_tag: u64,
                _parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> ::core::option::Option<::kernel_types::request::RequestPayloadRawParts> {
                ::core::option::Option::None
            }
        }

        impl #source_impl_generics_with_data #case_ident<'__request_payload_data> for #source
        where
            #source: #view_bound,
            #target: ::kernel_types::request::RequestPayload<'__request_payload_data>,
            #(#source_predicates,)*
        {
            #[inline]
            unsafe extern "C" fn request_payload_view_case(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> ::core::option::Option<::kernel_types::request::RequestPayloadRawParts> {
                if target_tag
                    != <#target as ::kernel_types::request::RequestPayload<'__request_payload_data>>::RUNTIME_TAG
                {
                    return ::core::option::Option::None;
                }

                #projection_body
            }
        }

        #[allow(non_snake_case, dead_code)]
        fn #check_ident #impl_generics () #check_where {
            fn assert_request_view<'__request_payload_data, __RequestViewSource, __RequestViewTarget>()
            where
                __RequestViewSource: ?Sized + #check_view_bound,
                __RequestViewTarget: ?Sized + ::kernel_types::request::RequestPayload<'__request_payload_data>,
            {
            }

            assert_request_view::<#source, #target>();
        }
    };

    (case_ident, items)
}

fn request_into_case_items(
    ident: &syn::Ident,
    generics: &Generics,
    spec: &RequestViewSpec,
    index: usize,
) -> (syn::Ident, proc_macro2::TokenStream) {
    let ProjectionGenerics { base, specialized, source_predicates, check_where } =
        ProjectionGenerics::prepare(generics, spec);
    let (impl_generics_with_data, _, _) = base.split_for_impl();
    let (impl_generics, ty_generics, base_where_clause) = generics.split_for_impl();
    let (source_impl_generics_with_data, _, _) = specialized.split_for_impl();
    let source = &spec.source;
    let target = &spec.target;
    let case_ident = format_ident!("__request_payload_into_case_for_{}_{}", ident, index);
    let check_ident = format_ident!("__request_payload_into_check_for_{}_{}", ident, index);

    let items = quote! {
        #[allow(non_camel_case_types)]
        #[doc(hidden)]
        trait #case_ident<'__request_payload_data> {
            unsafe extern "C" fn can_request_payload_into_case(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> bool;

            unsafe extern "C" fn request_payload_into_case(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
                out: *mut ::kernel_types::request::IoctlData<'__request_payload_data>,
            ) -> bool;
        }

        impl #impl_generics_with_data #case_ident<'__request_payload_data> for #ident #ty_generics #base_where_clause {
            #[inline]
            default unsafe extern "C" fn can_request_payload_into_case(
                _target_tag: u64,
                _parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> bool {
                false
            }

            #[inline]
            default unsafe extern "C" fn request_payload_into_case(
                _target_tag: u64,
                _parts: ::kernel_types::request::RequestPayloadRawParts,
                _out: *mut ::kernel_types::request::IoctlData<'__request_payload_data>,
            ) -> bool {
                false
            }
        }

        impl #source_impl_generics_with_data #case_ident<'__request_payload_data> for #source
        where
            #source: ::kernel_types::request::RequestPayloadInto<'__request_payload_data, #target>,
            #target: ::kernel_types::request::RequestPayload<'__request_payload_data>,
            #(#source_predicates,)*
        {
            #[inline]
            unsafe extern "C" fn can_request_payload_into_case(
                target_tag: u64,
                _parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> bool {
                target_tag == <#target as ::kernel_types::request::RequestPayload<'__request_payload_data>>::RUNTIME_TAG
            }

            #[inline]
            unsafe extern "C" fn request_payload_into_case(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
                out: *mut ::kernel_types::request::IoctlData<'__request_payload_data>,
            ) -> bool {
                if target_tag
                    != <#target as ::kernel_types::request::RequestPayload<'__request_payload_data>>::RUNTIME_TAG
                {
                    return false;
                }

                let source = unsafe { ::core::ptr::read(parts.data as *const #source) };
                let target = <#source as ::core::convert::Into<#target>>::into(source);
                unsafe {
                    ::core::ptr::write(out, ::kernel_types::request::IoctlData::from_t(target));
                }
                true
            }
        }

        #[allow(non_snake_case, dead_code)]
        fn #check_ident #impl_generics () #check_where {
            fn assert_request_into<'__request_payload_data, __RequestIntoSource, __RequestIntoTarget>()
            where
                __RequestIntoSource:
                    ::kernel_types::request::RequestPayloadInto<'__request_payload_data, __RequestIntoTarget>,
                __RequestIntoTarget: ::kernel_types::request::RequestPayload<'__request_payload_data>,
            {
            }

            assert_request_into::<#source, #target>();
        }
    };

    (case_ident, items)
}

fn repr_kinds(attrs: &[Attribute]) -> syn::Result<Vec<String>> {
    let mut kinds = Vec::new();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("repr")) {
        let metas = attr.parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)?;
        kinds.extend(metas.iter().filter_map(|meta| meta.path().get_ident().map(ToString::to_string)));
    }
    Ok(kinds)
}

#[proc_macro_derive(
    RequestPayload,
    attributes(request_view, request_view_mut, request_into)
)]
pub fn derive_request_payload(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let request_views = match request_view_attrs(&input.attrs) {
        Ok(views) => views,
        Err(err) => return err.to_compile_error().into(),
    };

    let reprs = match repr_kinds(&input.attrs) {
        Ok(reprs) => reprs,
        Err(error) => return error.to_compile_error().into(),
    };
    let needs_ffi_safe = match &input.data {
        Data::Union(_) => {
            return Error::new_spanned(
                &input.ident,
                "RequestPayload derive does not support unions",
            )
            .to_compile_error()
            .into();
        }
        Data::Struct(_) => !reprs.iter().any(|repr| matches!(repr.as_str(), "C" | "transparent")),
        Data::Enum(_) => !reprs.iter().any(|repr| matches!(repr.as_str(), "C" | "u8" | "u16" | "u32" | "u64" | "usize" | "i8" | "i16" | "i32" | "i64" | "isize")),
    };

    let ident = input.ident;
    let generics = input.generics;
    let (_, ty_generics, where_clause) = generics.split_for_impl();
    let mut request_view_case_items_out = Vec::new();
    let mut shared_case_idents = Vec::new();
    let mut mut_case_idents = Vec::new();
    let mut into_case_idents = Vec::new();

    for (index, spec) in request_views.iter().enumerate() {
        let (case_ident, items) = match spec.kind {
            RequestViewKind::Shared | RequestViewKind::Mutable => {
                request_view_case_items(&ident, &generics, spec, index)
            }
            RequestViewKind::Into => request_into_case_items(&ident, &generics, spec, index),
        };
        match spec.kind {
            RequestViewKind::Shared => shared_case_idents.push(case_ident),
            RequestViewKind::Mutable => mut_case_idents.push(case_ident),
            RequestViewKind::Into => into_case_idents.push(case_ident),
        }
        request_view_case_items_out.push(items);
    }

    let (impl_generics, _, _) = generics.split_for_impl();

    let ffi_safe_check_item = if needs_ffi_safe {
        let helper_ident = format_ident!("__request_payload_ffi_safe_check_for_{}", ident);

        quote! {
            #[allow(non_snake_case, dead_code)]
            fn #helper_ident #impl_generics () #where_clause {
                fn assert_impl<T: ::kernel_types::request::FfiSafe>() {}
                assert_impl::<#ident #ty_generics>();
            }
        }
    } else {
        quote! {}
    };

    let mut generics_with_data = generics.clone();
    generics_with_data
        .params
        .insert(0, parse_quote!('__request_payload_data));
    let (impl_generics_with_data, _, _) = generics_with_data.split_for_impl();
    let mut where_clause_with_data = where_clause.cloned().unwrap_or_else(|| WhereClause {
        where_token: parse_quote!(where),
        predicates: Punctuated::new(),
    });
    where_clause_with_data
        .predicates
        .push(parse_quote!(Self: '__request_payload_data));

    let shared_view_method = if shared_case_idents.is_empty() {
        quote! {}
    } else {
        quote! {
            #[inline]
            unsafe extern "C" fn shared_view_raw_parts(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> ::core::option::Option<::kernel_types::request::RequestPayloadRawParts> {
                #(
                    if let ::core::option::Option::Some(target_parts) = unsafe {
                        <Self as #shared_case_idents<'__request_payload_data>>::request_payload_view_case(
                            target_tag,
                            parts,
                        )
                    } {
                        return ::core::option::Option::Some(target_parts);
                    }
                )*

                ::core::option::Option::None
            }
        }
    };

    let mut_view_method = if mut_case_idents.is_empty() {
        quote! {}
    } else {
        quote! {
            #[inline]
            unsafe extern "C" fn mut_view_raw_parts(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> ::core::option::Option<::kernel_types::request::RequestPayloadRawParts> {
                #(
                    if let ::core::option::Option::Some(target_parts) = unsafe {
                        <Self as #mut_case_idents<'__request_payload_data>>::request_payload_view_case(
                            target_tag,
                            parts,
                        )
                    } {
                        return ::core::option::Option::Some(target_parts);
                    }
                )*

                ::core::option::Option::None
            }
        }
    };

    let into_method = if into_case_idents.is_empty() {
        quote! {}
    } else {
        quote! {
            #[inline]
            unsafe extern "C" fn can_into_request_data(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> bool {
                #(
                    if unsafe {
                        <Self as #into_case_idents<'__request_payload_data>>::can_request_payload_into_case(
                            target_tag,
                            parts,
                        )
                    } {
                        return true;
                    }
                )*

                false
            }

            #[inline]
            unsafe extern "C" fn into_request_data(
                target_tag: u64,
                parts: ::kernel_types::request::RequestPayloadRawParts,
                out: *mut ::kernel_types::request::IoctlData<'__request_payload_data>,
            ) -> bool {
                #(
                    if unsafe {
                        <Self as #into_case_idents<'__request_payload_data>>::request_payload_into_case(
                            target_tag,
                            parts,
                            out,
                        )
                    } {
                        return true;
                    }
                )*

                false
            }
        }
    };

    quote! {
        #ffi_safe_check_item
        #(#request_view_case_items_out)*

        unsafe impl #impl_generics_with_data ::kernel_types::request::RequestPayload<'__request_payload_data>
            for #ident #ty_generics #where_clause_with_data
        {
            const RUNTIME_TAG: u64 = ::kernel_types::request::type_tag::<Self>();

            #[inline]
            extern "C" fn static_size() -> ::core::option::Option<usize> {
                ::core::option::Option::Some(::core::mem::size_of::<Self>())
            }

            #[inline]
            extern "C" fn shared_raw_parts(
                payload: &Self,
            ) -> ::kernel_types::request::RequestPayloadRawParts {
                ::kernel_types::request::RequestPayloadRawParts {
                    data: payload as *const Self as *mut u8,
                    metadata: 0,
                    bytes: ::core::mem::size_of::<Self>(),
                }
            }

            #[inline]
            extern "C" fn mut_raw_parts(
                payload: &mut Self,
            ) -> ::kernel_types::request::RequestPayloadRawParts {
                ::kernel_types::request::RequestPayloadRawParts {
                    data: payload as *mut Self as *mut u8,
                    metadata: 0,
                    bytes: ::core::mem::size_of::<Self>(),
                }
            }

            #[inline]
            unsafe extern "C" fn shared_from_raw_parts<'payload>(
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> &'payload Self {
                unsafe { &*(parts.data as *const Self) }
            }

            #[inline]
            unsafe extern "C" fn mut_from_raw_parts<'payload>(
                parts: ::kernel_types::request::RequestPayloadRawParts,
            ) -> &'payload mut Self {
                unsafe { &mut *(parts.data as *mut Self) }
            }

            #shared_view_method
            #mut_view_method
            #into_method
        }
    }
    .into()
}
#[proc_macro_attribute]
pub fn request_handler(args: TokenStream, input: TokenStream) -> TokenStream {
    if !args.is_empty() {
        return Error::new(
            Span::call_site(),
            "#[request_handler] does not accept arguments",
        )
        .to_compile_error()
        .into();
    }

    let input2 = proc_macro2::TokenStream::from(input);
    if let Ok(mut func) = parse2::<ItemFn>(input2.clone()) {
        if let Err(e) = validate_function(&func.sig, true) {
            return e.to_compile_error().into();
        }

        return transform_handler(&func.attrs, &func.vis, &mut func.sig, &func.block).into();
    }

    if let Ok(mut func) = parse2::<ImplItemFn>(input2) {
        if let Err(e) = validate_function(&func.sig, true) {
            return e.to_compile_error().into();
        }

        return transform_handler(&func.attrs, &func.vis, &mut func.sig, &func.block).into();
    }

    Error::new(
        Span::call_site(),
        "#[request_handler] expects a free function or associated function",
    )
    .to_compile_error()
    .into()
}

#[proc_macro_attribute]
pub fn lifecycle_handler(args: TokenStream, input: TokenStream) -> TokenStream {
    if !args.is_empty() {
        return Error::new(Span::call_site(), "#[lifecycle_handler] does not accept arguments").to_compile_error().into();
    }
    let mut function = parse_macro_input!(input as ItemFn);
    if let Err(error) = validate_function(&function.sig, false) {
        return error.to_compile_error().into();
    }
    transform_handler(&function.attrs, &function.vis, &mut function.sig, &function.block).into()
}

fn type_is_mut_ref(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => r.mutability.is_some(),
        Type::Paren(p) => type_is_mut_ref(&p.elem),
        Type::Group(g) => type_is_mut_ref(&g.elem),
        _ => false,
    }
}

fn validate_function(sig: &Signature, request: bool) -> syn::Result<()> {
    if sig.asyncness.is_none() {
        return Err(Error::new_spanned(
            sig.fn_token,
            "#[request_handler] expects an async fn",
        ));
    }

    if let Some(abi) = &sig.abi {
        return Err(Error::new_spanned(
            abi,
            "#[request_handler] applies the ABI automatically; remove the explicit 'extern' declaration",
        ));
    }

    if let Some(variadic) = &sig.variadic {
        return Err(Error::new_spanned(
            variadic,
            "#[request_handler] does not support variadic parameters",
        ));
    }

    if request && !sig.inputs.iter().any(|arg| match arg {
        FnArg::Typed(pat_ty) => type_is_mut_ref(&pat_ty.ty),
        FnArg::Receiver(_) => false,
    }) {
        return Err(Error::new_spanned(
            sig,
            "#[request_handler] requires a mutable typed request parameter",
        ));
    }

    for input in &sig.inputs {
        match input {
            FnArg::Receiver(rec) => {
                return Err(Error::new_spanned(
                    rec,
                    "#[request_handler] only supports free functions (no self receiver)",
                ));
            }
            FnArg::Typed(pat_ty) => {
                if type_is_mut_ref(&pat_ty.ty) {
                    continue;
                }

                if !matches!(*pat_ty.pat, Pat::Ident(_)) {
                    return Err(Error::new_spanned(
                        &pat_ty.pat,
                        "#[request_handler] parameters must be simple identifiers",
                    ));
                }
            }
        }
    }

    match &sig.output {
        ReturnType::Default => {
            return Err(Error::new_spanned(
                sig,
                "#[request_handler] function must return Result<DriverStep, KernelError>",
            ));
        }
        ReturnType::Type(_, _) => {}
    }

    Ok(())
}

fn transform_handler(
    attrs: &[Attribute],
    vis: &syn::Visibility,
    sig: &mut Signature,
    body: &syn::Block,
) -> proc_macro2::TokenStream {
    let fn_ident = sig.ident.clone();
    let original_output = match &sig.output {
        ReturnType::Type(_, ty) => ty.clone(),
        ReturnType::Default => unreachable!(),
    };
    let lifetime = sig.inputs.iter().find_map(|arg| {
        let FnArg::Typed(input) = arg else { return None };
        let Type::Reference(reference) = &*input.ty else { return None };
        reference.mutability.and(reference.lifetime.clone())
    }).unwrap_or_else(|| {
        let lifetime: syn::Lifetime = parse_quote!('__request);
        sig.generics.params.insert(0, parse_quote!('__request));
        lifetime
    });
    let mut batches = Vec::new();
    let mut request_type = None;
    for arg in &mut sig.inputs {
        if let FnArg::Typed(input) = arg {
            if let Type::Reference(reference) = &mut *input.ty {
                reference.lifetime = Some(lifetime.clone());
                if reference.mutability.is_some() {
                    let request = match &*reference.elem {
                        Type::Slice(slice) => &*slice.elem,
                        other => other,
                    };
                    if let Type::Path(path) = request {
                        request_type = path.path.segments.last().map(|segment| segment.ident.clone());
                    }
                }
                if reference.mutability.is_some() && let Type::Slice(slice) = &*reference.elem {
                    let Pat::Ident(name) = &*input.pat else {
                        return Error::new_spanned(&input.pat, "expected a batch identifier").to_compile_error();
                    };
                    let element = &slice.elem;
                    input.ty = parse_quote!(::kernel_api::request::RequestBatch<#lifetime, #element>);
                    batches.push(name.ident.clone());
                }
            }
        }
    }
    sig.asyncness = None;
    sig.abi = Some(parse_quote!(extern "C"));
    sig.output = parse_quote!(-> ::kernel_api::async_ffi::AbiFuture<#lifetime, #original_output>);
    let statements = &body.stmts;
    quote! {
        #(#attrs)*
        #vis #sig {
            #(let #batches = #batches.into_slice();)*
            ::kernel_api::async_ffi::FutureExt::into_abi(async move {
                let _bench_span = ::kernel_api::benchmark::span(concat!(
                    module_path!(), "::", stringify!(#fn_ident), "(", stringify!(#request_type), "):", line!()
                ));
                #(#statements)*
            })
        }
    }
}



#[proc_macro_attribute]
pub fn exception_handler(args: TokenStream, input: TokenStream) -> TokenStream {
    if !args.is_empty() {
        return Error::new(
            Span::call_site(),
            "#[exception_handler] does not accept arguments",
        )
        .to_compile_error()
        .into();
    }

    let mut func = parse_macro_input!(input as ItemFn);

    if let Err(e) = validate_exception_handler(&func) {
        return e.to_compile_error().into();
    }

    transform_exception_handler(&mut func).into()
}

fn validate_exception_handler(func: &ItemFn) -> syn::Result<()> {
    let sig = &func.sig;

    if sig.constness.is_some() {
        return Err(Error::new_spanned(
            sig.constness,
            "#[exception_handler] does not support const functions",
        ));
    }

    if sig.asyncness.is_some() {
        return Err(Error::new_spanned(
            sig.asyncness,
            "#[exception_handler] does not support async functions",
        ));
    }

    if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() {
        return Err(Error::new_spanned(
            &sig.generics,
            "#[exception_handler] does not support generic functions",
        ));
    }

    if let Some(abi) = &sig.abi {
        return Err(Error::new_spanned(
            abi,
            "#[exception_handler] applies the ABI automatically; remove the explicit 'extern' declaration",
        ));
    }

    if let Some(variadic) = &sig.variadic {
        return Err(Error::new_spanned(
            variadic,
            "#[exception_handler] does not support variadic parameters",
        ));
    }

    let param_count = sig.inputs.len();
    if param_count != 1 && param_count != 2 {
        return Err(Error::new_spanned(
            &sig.inputs,
            "#[exception_handler] expects either (State) or (State, error_code)",
        ));
    }

    for input in &sig.inputs {
        if let FnArg::Receiver(rec) = input {
            return Err(Error::new_spanned(
                rec,
                "#[exception_handler] only supports free functions (no self receiver)",
            ));
        }
    }

    let Some(FnArg::Typed(state_arg)) = sig.inputs.first() else {
        return Err(Error::new_spanned(
            &sig.inputs,
            "#[exception_handler] expects a State parameter",
        ));
    };

    if !matches!(*state_arg.pat, Pat::Ident(_)) {
        return Err(Error::new_spanned(
            &state_arg.pat,
            "#[exception_handler] parameters must be simple identifiers",
        ));
    }

    if !type_is_exception_state(&state_arg.ty) {
        return Err(Error::new_spanned(
            &state_arg.ty,
            "#[exception_handler] first parameter must be State, &State, or &mut State",
        ));
    }

    if param_count == 2 {
        let Some(FnArg::Typed(error_arg)) = sig.inputs.iter().nth(1) else {
            return Err(Error::new_spanned(
                &sig.inputs,
                "#[exception_handler] error-code parameter must be a typed argument",
            ));
        };

        if !matches!(*error_arg.pat, Pat::Ident(_)) {
            return Err(Error::new_spanned(
                &error_arg.pat,
                "#[exception_handler] parameters must be simple identifiers",
            ));
        }

        if !type_is_exception_context(&error_arg.ty) {
            return Err(Error::new_spanned(
                &error_arg.ty,
                "#[exception_handler] second parameter must be u64, PageFaultErrorCode, or Aarch64ExceptionInfo",
            ));
        }
    }

    match &sig.output {
        ReturnType::Default => {}
        ReturnType::Type(_, ty) if matches!(&**ty, Type::Never(_)) => {}
        ReturnType::Type(_, ty) => {
            return Err(Error::new_spanned(
                ty,
                "#[exception_handler] functions must return () or !",
            ));
        }
    }

    Ok(())
}

fn transform_exception_handler(func: &mut ItemFn) -> proc_macro2::TokenStream {
    let attrs = func.attrs.clone();
    let wrapper_attrs: Vec<_> = attrs
        .iter()
        .filter(|attr| {
            attr.path().is_ident("cfg")
                || attr.path().is_ident("cfg_attr")
                || attr.path().is_ident("doc")
                || attr.path().is_ident("allow")
        })
        .cloned()
        .collect();

    let vis = &func.vis;
    let wrapper_ident = func.sig.ident.clone();
    let inner_ident = format_ident!("__exception_handler_impl_{}", wrapper_ident);
    let wrapper_kind = func.sig.inputs.iter().nth(1).map(|input| match input {
        FnArg::Typed(argument) if type_is_aarch64_exception_info(&argument.ty) => {
            quote! { exception_info }
        }
        _ => quote! { error_code },
    });

    normalize_exception_state_param(&mut func.sig);
    func.sig.ident = inner_ident.clone();
    func.sig.abi = Some(parse_quote!(extern "C"));

    let inner_sig = &func.sig;
    let body = &func.block;

    let wrapper = if let Some(wrapper_kind) = wrapper_kind {
        quote! {
            crate::platform_exception_handler_wrapper!(#vis #wrapper_ident, #inner_ident, #wrapper_kind);
        }
    } else {
        quote! {
            crate::platform_exception_handler_wrapper!(#vis #wrapper_ident, #inner_ident, no_error_code);
        }
    };

    quote! {
        #(#attrs)*
        #inner_sig #body

        #(#wrapper_attrs)*
        #wrapper
    }
}

fn normalize_exception_state_param(sig: &mut Signature) {
    let Some(FnArg::Typed(state_arg)) = sig.inputs.iter_mut().next() else {
        return;
    };

    if matches!(&*state_arg.ty, Type::Reference(_)) {
        return;
    }

    let state_ty = state_arg.ty.clone();
    state_arg.ty = Box::new(parse_quote!(&mut #state_ty));
}

fn type_is_exception_state(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => type_is_exception_state(&r.elem),
        Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|s| s.ident == "State")
            .unwrap_or(false),
        Type::Paren(p) => type_is_exception_state(&p.elem),
        Type::Group(g) => type_is_exception_state(&g.elem),
        _ => false,
    }
}

fn type_is_exception_error_code(ty: &Type) -> bool {
    match ty {
        Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|s| s.ident == "u64" || s.ident == "PageFaultErrorCode")
            .unwrap_or(false),
        Type::Paren(p) => type_is_exception_error_code(&p.elem),
        Type::Group(g) => type_is_exception_error_code(&g.elem),
        _ => false,
    }
}

fn type_is_aarch64_exception_info(ty: &Type) -> bool {
    match ty {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "Aarch64ExceptionInfo"),
        Type::Paren(paren) => type_is_aarch64_exception_info(&paren.elem),
        Type::Group(group) => type_is_aarch64_exception_info(&group.elem),
        _ => false,
    }
}

fn type_is_exception_context(ty: &Type) -> bool {
    type_is_exception_error_code(ty) || type_is_aarch64_exception_info(ty)
}
