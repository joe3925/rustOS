use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};
use syn::parse::ParseStream;
use syn::{
    Attribute, BinOp, Expr, Fields, FieldsNamed, Ident, Item, ItemConst, ItemMod, ItemStruct, Lit, LitInt,
    Token, Type, Visibility, braced, parse_file, parse_quote, parse_str,
};
use user_types::exception::{
    Arm64Registers, ExceptionContext, ExceptionFrame, ExceptionRecord, ExceptionRegisters,
    ImageInfo, StackBounds, UnwindCursor, UnwindFrame, Vector128, X64FloatState, X64Registers,
};
use user_types::executor::ExecutorDomainUpdate;
use user_types::io::{IoBatch, IoCompletion, IoOp};
use user_types::object::{DeviceInfo, DeviceInterfaceId};
use user_types::security::DeviceGrant;
use user_types::startup::ProcessStartup;
use user_types::syscall::SYSCALL_COUNT;
use user_types::syscalls;

fn c_name(name: &str) -> String {
    match name {
        "c_void" => "void".into(),
        "c_char" => "char".into(),
        "u8" => "uint8_t".into(),
        "u16" => "uint16_t".into(),
        "u32" => "uint32_t".into(),
        "u64" => "uint64_t".into(),
        "i32" => "int32_t".into(),
        "i64" => "int64_t".into(),
        "usize" => "size_t".into(),
        _ => name.into(),
    }
}

pub(crate) fn c_type(ty: &Type) -> String {
    match ty {
        Type::Never(_) => "__declspec(noreturn) void".into(),
        Type::Path(path) => c_name(&path.path.segments.last().unwrap().ident.to_string()),
        Type::Ptr(pointer) => {
            let qualifier = if pointer.const_token.is_some() {
                "const "
            } else {
                ""
            };
            format!("{qualifier}{} *", c_type(&pointer.elem))
        }
        _ => panic!("Unsupported ABI type in user_types"),
    }
}

fn upper(name: &str) -> String {
    if !name.chars().any(|c| c.is_ascii_lowercase()) {
        return name.to_string();
    }
    let mut result = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && !result.is_empty() {
            result.push('_');
        }
        result.push(c.to_ascii_uppercase());
    }
    result
}

pub(crate) fn representation(attrs: &[Attribute]) -> Option<String> {
    attrs
        .iter()
        .find(|attr| attr.path().is_ident("repr"))
        .map(|attr| attr.parse_args::<Ident>().unwrap().to_string())
}

pub(crate) fn module_path(file: &Path, module: &ItemMod) -> PathBuf {
    assert!(
        module.content.is_none(),
        "Inline ABI modules are unsupported"
    );
    let root = match file.file_stem().unwrap().to_str().unwrap() {
        "lib" | "mod" => file.parent().unwrap().to_owned(),
        _ => file.with_extension(""),
    };
    let path = root.join(module.ident.to_string());
    let source = path.with_extension("rs");
    if source.is_file() {
        source
    } else {
        path.join("mod.rs")
    }
}

#[derive(Default)]
pub(crate) struct Header {
    pub(crate) declarations: String,
    pub(crate) records: String,
    constants: BTreeMap<String, u64>,
}

impl Header {
    fn value(&self, expr: &Expr) -> u64 {
        match expr {
            Expr::Lit(literal) => match &literal.lit {
                Lit::Int(value) => value.base10_parse().unwrap(),
                _ => panic!("Expected an integer ABI constant"),
            },
            Expr::Binary(binary) => {
                let left = self.value(&binary.left);
                let right = self.value(&binary.right);
                match binary.op {
                    BinOp::Shl(_) => left << right,
                    BinOp::Mul(_) => left * right,
                    BinOp::Add(_) => left + right,
                    BinOp::BitOr(_) => left | right,
                    _ => panic!("Unsupported ABI constant operation"),
                }
            }
            Expr::MethodCall(call) if call.method == "union" && call.args.len() == 1 => {
                self.value(&call.receiver) | self.value(&call.args[0])
            }
            Expr::Cast(cast) if c_type(&cast.ty) == "size_t" => self.value(&cast.expr),
            Expr::Paren(paren) => self.value(&paren.expr),
            Expr::Path(path) => {
                let name = path
                    .path
                    .segments
                    .iter()
                    .map(|part| upper(&part.ident.to_string()))
                    .collect::<Vec<_>>()
                    .join("_");
                self.constants[&name]
            }
            _ => panic!("Unsupported ABI constant in user_types"),
        }
    }

    fn constant(&mut self, name: &str, value: u64, ty: &str) {
        let bits = match ty {
            "uint16_t" => 16,
            "uint32_t" => 32,
            "uint64_t" | "size_t" | "ObjectRights" => 64,
            _ => panic!("Unexpected type {ty} for {name}"),
        };
        assert!(
            self.constants.insert(name.to_string(), value).is_none(),
            "Duplicate {name}"
        );
        writeln!(self.declarations, "#define {name} UINT{bits}_C({value})").unwrap();
    }

    pub(crate) fn constant_item(&mut self, item: &ItemConst) {
        if let Expr::Lit(literal) = item.expr.as_ref()
            && let Lit::Str(value) = &literal.lit
        {
            writeln!(self.declarations, "#define {} {:?}", item.ident, value.value()).unwrap();
            return;
        }
        self.constant(
            &item.ident.to_string(),
            self.value(&item.expr),
            &c_type(&item.ty),
        );
    }

    pub(crate) fn record(&mut self, record: ItemStruct) {
        let Fields::Named(fields) = record.fields else {
            panic!("Invalid record {}", record.ident)
        };
        self.aggregate("struct", &record.ident, fields);
    }

    fn declaration(&self, mut name: String, mut ty: &Type) -> String {
        while let Type::Array(array) = ty {
            write!(name, "[{}]", self.value(&array.len)).unwrap();
            ty = &array.elem;
        }
        format!("{} {name}", c_type(ty))
    }

    fn aggregate(&mut self, kind: &str, ident: &Ident, fields: FieldsNamed) {
        let name = c_name(&ident.to_string());
        writeln!(self.records, "typedef {kind} {name} {{").unwrap();
        for field in fields.named {
            let declaration = self.declaration(field.ident.unwrap().to_string(), &field.ty);
            writeln!(self.records, "    {declaration};").unwrap();
        }
        writeln!(self.records, "}} {name};\n").unwrap();
    }

    fn module(&mut self, file: &Path) {
        let source = fs::read_to_string(file).unwrap();
        for item in parse_file(&source).unwrap().items {
            match item {
                Item::Mod(module) if matches!(module.vis, Visibility::Public(_)) => {
                    self.module(&module_path(file, &module));
                }
                Item::Type(alias) if matches!(alias.vis, Visibility::Public(_)) => {
                    writeln!(
                        self.declarations,
                        "typedef {} {};",
                        c_type(&alias.ty),
                        c_name(&alias.ident.to_string())
                    )
                    .unwrap();
                }
                Item::Const(item) if matches!(item.vis, Visibility::Public(_)) => {
                    self.constant_item(&item);
                }
                Item::Union(item) if matches!(item.vis, Visibility::Public(_)) => {
                    assert_eq!(representation(&item.attrs).as_deref(), Some("C"));
                    self.aggregate("union", &item.ident, item.fields);
                }
                Item::Struct(record) if matches!(record.vis, Visibility::Public(_)) => {
                    match representation(&record.attrs).as_deref() {
                        Some("C") => self.record(record),
                        Some("transparent") => {
                            assert_eq!(record.fields.len(), 1);
                            let field = record.fields.iter().next().unwrap();
                            let name = c_name(&record.ident.to_string());
                            let declaration = self.declaration(name, &field.ty);
                            writeln!(self.declarations, "typedef {declaration};").unwrap();
                        }
                        _ => panic!("Unsupported ABI record {}", record.ident),
                    }
                }
                Item::Enum(item) if matches!(item.vis, Visibility::Public(_)) => {
                    let Some(repr) = representation(&item.attrs) else {
                        continue;
                    };
                    let ty = c_name(&repr);
                    let name = item.ident.to_string();
                    writeln!(self.declarations, "typedef {ty} {};", c_name(&name)).unwrap();
                    for variant in item.variants {
                        let suffix = upper(&variant.ident.to_string());
                        let value = self.value(&variant.discriminant.unwrap().1);
                        self.constant(&format!("{}_{suffix}", upper(&name)), value, &ty);
                    }
                }
                Item::Macro(item) => {
                    match item.mac.path.get_ident().unwrap().to_string().as_str() {
                        "macro_rules" | "syscalls" => {}
                        "device_record" => {
                            let fields = item.mac.tokens;
                            self.record(parse_quote!(struct #fields));
                        }
                        "bitflags" => item
                            .mac
                            .parse_body_with(|input: ParseStream| {
                                input.call(Attribute::parse_outer)?;
                                input.parse::<Token![pub]>()?;
                                input.parse::<Token![struct]>()?;
                                let name = input.parse::<Ident>()?.to_string();
                                input.parse::<Token![:]>()?;
                                let ty = c_type(&input.parse::<Type>()?);
                                writeln!(self.declarations, "typedef {ty} {};", c_name(&name))
                                    .unwrap();
                                let flags;
                                braced!(flags in input);
                                while !flags.is_empty() {
                                    flags.parse::<Token![const]>()?;
                                    let flag: Ident = flags.parse()?;
                                    flags.parse::<Token![=]>()?;
                                    let value = self.value(&flags.parse::<Expr>()?);
                                    flags.parse::<Token![;]>()?;
                                    self.constant(&format!("{}_{flag}", upper(&name)), value, &ty);
                                }
                                Ok(())
                            })
                            .unwrap(),
                        "syscall_errors" => item
                            .mac
                            .parse_body_with(|input: ParseStream| {
                                self.declarations.push_str("typedef uint16_t ErrClass;\n");
                                while !input.is_empty() {
                                    let class = input.parse::<Ident>()?.to_string();
                                    input.parse::<Token![=]>()?;
                                    let value = input.parse::<LitInt>()?.base10_parse()?;
                                    self.constant(
                                        &format!("ERR_CLASS_{}", upper(&class)),
                                        value,
                                        "uint16_t",
                                    );
                                    input.parse::<Token![=>]>()?;
                                    let group = input.parse::<Ident>()?.to_string();
                                    writeln!(
                                        self.declarations,
                                        "typedef uint16_t {};",
                                        c_name(&group)
                                    )
                                    .unwrap();
                                    let codes;
                                    braced!(codes in input);
                                    while !codes.is_empty() {
                                        let name = codes.parse::<Ident>()?.to_string();
                                        codes.parse::<Token![=]>()?;
                                        let value = codes.parse::<LitInt>()?.base10_parse()?;
                                        codes.parse::<Token![,]>()?;
                                        self.constant(
                                            &format!("{}_{}", upper(&group), upper(&name)),
                                            value,
                                            "uint16_t",
                                        );
                                    }
                                }
                                Ok(())
                            })
                            .unwrap(),
                        name => panic!("Unrecognized ABI macro {name}"),
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn generate(types_src: &Path, output: &Path) {
    let mut header = Header::default();
    header.module(&types_src.join("lib.rs"));
    header.constant("SYSCALL_COUNT", SYSCALL_COUNT as u64, "size_t");
    let mut raw = String::new();
    macro_rules! declarations {
        ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
            $(
                header.constant(stringify!($id), $number, "size_t");
                let args: &[(&str, &str)] = &[$((stringify!($arg), stringify!($ty))),*];
                let params = args.iter().map(|(arg, ty)| {
                    let ty = parse_str::<Type>(&ty.replace("$crate", "crate")).unwrap();
                    format!("{} {arg}", c_type(&ty))
                }).collect::<Vec<_>>().join(", ");
                let params = if params.is_empty() { "void" } else { &params };
                writeln!(raw, "uint64_t {}({params});", stringify!($name)).unwrap();
            )*
        };
    }
    syscalls!(declarations);
    raw.push_str("uint64_t sys_io_enqueue(RawHandle queue, const IoOp *op);\n");
    raw.push_str("uint64_t sys_io_enqueue_batch(RawHandle queue, const IoBatch *batch);\n");
    raw.push_str("uint64_t sys_io_submit(RawHandle domain, RawHandle queue, const IoOp *op);\n");
    raw.push_str("uint64_t sys_io_execute(RawHandle queue, const IoOp *op, IoCompletion *out);\n");
    let mut out = String::from(
        "#ifndef LEEWARD_USER_TYPES_H\n#define LEEWARD_USER_TYPES_H\n#include <stddef.h>\n#include <stdint.h>\n\n",
    );
    out.push_str(&header.declarations);
    out.push_str("\n#pragma pack(push, 8)\n");
    out.push_str(&header.records);
    out.push_str("#pragma pack(pop)\n\n");
    for (name, size) in [
        ("ProcessStartup", size_of::<ProcessStartup>()),
        ("DeviceInterfaceId", size_of::<DeviceInterfaceId>()),
        ("DeviceGrant", size_of::<DeviceGrant>()),
        ("DeviceInfo", size_of::<DeviceInfo>()),
        ("IoBatch", size_of::<IoBatch>()),
        ("IoCompletion", size_of::<IoCompletion>()),
        ("IoOp", size_of::<IoOp>()),
        ("ExceptionRecord", size_of::<ExceptionRecord>()),
        ("Vector128", size_of::<Vector128>()),
        ("X64FloatState", size_of::<X64FloatState>()),
        ("X64Registers", size_of::<X64Registers>()),
        ("Arm64Registers", size_of::<Arm64Registers>()),
        ("ExceptionRegisters", size_of::<ExceptionRegisters>()),
        ("ExceptionContext", size_of::<ExceptionContext>()),
        ("ExceptionFrame", size_of::<ExceptionFrame>()),
        ("StackBounds", size_of::<StackBounds>()),
        ("ImageInfo", size_of::<ImageInfo>()),
        ("UnwindCursor", size_of::<UnwindCursor>()),
        ("UnwindFrame", size_of::<UnwindFrame>()),
    ] {
        writeln!(
            out,
            "typedef char {name}SizeCheck[(sizeof({name}) == {size}) ? 1 : -1];"
        )
        .unwrap();
    }
    writeln!(
        out,
        "typedef char WeightOffsetCheck[(offsetof(ExecutorDomainUpdate, weight) == {}) ? 1 : -1];",
        offset_of!(ExecutorDomainUpdate, weight)
    )
    .unwrap();
    for (record, field, offset) in [
        ("ExceptionFrame", "record", offset_of!(ExceptionFrame, record)),
        ("ExceptionFrame", "context", offset_of!(ExceptionFrame, context)),
        ("ExceptionContext", "registers", offset_of!(ExceptionContext, registers)),
        ("X64Registers", "rip", offset_of!(X64Registers, rip)),
        ("X64Registers", "fp", offset_of!(X64Registers, fp)),
        ("X64FloatState", "xmm", offset_of!(X64FloatState, xmm)),
        ("Arm64Registers", "pc", offset_of!(Arm64Registers, pc)),
        ("Arm64Registers", "q", offset_of!(Arm64Registers, q)),
        ("UnwindFrame", "handler", offset_of!(UnwindFrame, handler)),
    ] {
        writeln!(
            out,
            "typedef char {record}_{field}OffsetCheck[(offsetof({record}, {field}) == {offset}) ? 1 : -1];"
        )
        .unwrap();
    }
    out.push_str("\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n");
    out.push_str(&raw);
    out.push_str("#ifdef __cplusplus\n}\n#endif\n#endif\n");
    fs::write(output, out).unwrap();
}
