use crate::types::{Header, c_type, module_path, representation};
use std::fmt::Write;
use std::fs;
use std::path::Path;
use syn::{FnArg, Ident, Item, Pat, ReturnType, Visibility, parse_file, parse_quote};

pub fn generate(source: &Path, output: &Path) {
    let mut files = vec![source.join("src/lib.rs")];
    let mut header = Header::default();
    let mut functions = String::new();
    while let Some(file) = files.pop() {
        let module = parse_file(&fs::read_to_string(&file).unwrap()).unwrap();
        for item in module.items {
            match item {
                Item::Mod(module) => files.push(module_path(&file, &module)),
                Item::Const(item) if matches!(item.vis, Visibility::Public(_)) => {
                    header.constant_item(&item);
                }
                Item::Struct(mut record) if matches!(record.vis, Visibility::Public(_)) => {
                    assert_eq!(representation(&record.attrs).as_deref(), Some("C"));
                    if record.ident == "BlockingQueue" {
                        record = parse_quote!(
                            struct BlockingQueue {
                                opaque: [u64; 3],
                            }
                        );
                    }
                    header.record(record);
                }
                Item::Fn(function) if function.sig.abi.is_some() => {
                    let sig = function.sig;
                    let name = sig.ident;
                    assert!(
                        sig.abi
                            .and_then(|abi| abi.name)
                            .is_some_and(|abi| abi.value() == "C"),
                        "Missing C calling convention for {name}"
                    );
                    assert!(
                        function.attrs.iter().any(|attr| {
                            attr.path().is_ident("unsafe")
                                && attr.parse_args::<Ident>().is_ok_and(|id| id == "no_mangle")
                        }),
                        "Missing unmangled C export for {name}"
                    );
                    let result = match sig.output {
                        ReturnType::Default => "void".into(),
                        ReturnType::Type(_, ty) => match c_type(&ty).as_str() {
                            "uint64_t" => "Status".into(),
                            other => other.to_string(),
                        },
                    };
                    write!(functions, "{result} {name}(").unwrap();
                    if sig.inputs.is_empty() {
                        functions.push_str("void");
                    }
                    for (index, input) in sig.inputs.iter().enumerate() {
                        let FnArg::Typed(arg) = input else {
                            panic!("Unexpected method {name}")
                        };
                        let Pat::Ident(param) = arg.pat.as_ref() else {
                            panic!("Missing parameter name for {name}")
                        };
                        if index != 0 {
                            functions.push_str(", ");
                        }
                        write!(functions, "{} {}", c_type(&arg.ty), param.ident).unwrap();
                    }
                    functions.push_str(");\n");
                }
                _ => {}
            }
        }
    }
    let mut out = String::from(
        "#ifndef LEEWARD_USER_API_H\n#define LEEWARD_USER_API_H\n#include <user_types.h>\n\ntypedef uint64_t Status;\n#define OK UINT64_C(0)\n",
    );
    out.push_str(&header.declarations);
    out.push_str(
        "#ifdef __cplusplus\n#define LEEWARD_EXCEPTION_DISPATCH(id) extern \"C\" __declspec(dllexport) __declspec(noreturn) void leeward_exception_dispatch_v1(uint64_t id)\n\
         #else\n#define LEEWARD_EXCEPTION_DISPATCH(id) __declspec(dllexport) __declspec(noreturn) void leeward_exception_dispatch_v1(uint64_t id)\n#endif\n",
    );
    out.push_str("\n#pragma pack(push, 8)\n");
    out.push_str(&header.records);
    out.push_str("#pragma pack(pop)\n\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n");
    out.push_str("__declspec(noreturn) void start(const ProcessStartup *startup);\n");
    out.push_str("Status exception_capture(ExceptionContext *out);\n");
    out.push_str("Status exception_raise(const ExceptionRecord *record);\n");
    out.push_str(&functions);
    out.push_str("#ifdef __cplusplus\n}\n#endif\n#endif\n");
    fs::write(output, out).unwrap();
}
