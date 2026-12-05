use alloc::{format, vec};
use alloc::string::String;
use alloc::vec::Vec;
use core::str::from_utf8;
use crate::alloc::string::ToString;
use crate::drivers::pnp::driver_index::escape_key;
use crate::error::error_with_message;
use crate::file_system::file::File;
use crate::registry::reg::{create_key, get_value, get_values, set_value};
use kernel_types::error::{
    DriverErrorKind, KernelError, ResultErrorContext,
};
use kernel_types::fs::{OpenFlags, Path};
use kernel_types::pnp::{BootType, DriverRole};
use kernel_types::status::Data;
use toml::Spanned;
use toml::de::{DeInteger, DeTable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterPosition {
    Upper,
    Lower,
}
impl FilterPosition {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "upper" => Some(Self::Upper),
            "lower" => Some(Self::Lower),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterTarget {
    Hwid(String),
    Class(String),
    Driver(String),
}
#[derive(Debug, Clone)]
pub struct RegWrite {
    pub path: String,
    pub values: Vec<(String, Data)>,
}

#[derive(Debug)]
pub struct FilterSpec {
    pub position: FilterPosition,
    pub order: u32,
    pub target: FilterTarget,
}

#[derive(Debug)]
pub struct DriverToml {
    pub image: String,
    pub start: BootType,
    pub hwids: Vec<String>,         // function-only
    pub role: DriverRole,           // default Function
    pub class: Option<String>,      // optional for function drivers
    pub filter: Option<FilterSpec>, // present when role==Filter
    pub reg_writes: Vec<RegWrite>,
}

#[inline(always)]
fn inner<T>(s: &Spanned<T>) -> &T {
    s.get_ref()
}

async fn ensure_directory(path: &Path) -> Result<(), KernelError> {
    File::make_dir(path).await.with_context(|| format!("creating directory `{path:?}`"))
}

pub async fn parse_driver_toml(path: &Path) -> Result<DriverToml, KernelError> {
    let f = File::open(path, &[OpenFlags::ReadOnly, OpenFlags::Open]).await?;
    let mut bytes = vec![0u8; f.size as usize];
    let read = f.read_exact_at(0, &mut bytes).await;
    let close = f.close().await;
    read?;
    close?;
    let src = from_utf8(&bytes).map_err(|_| {
        error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("driver manifest is not valid UTF-8"),
        )
    })?;

    let (tbl_span, errors) = DeTable::parse_recoverable(src);
    if !errors.is_empty() {
        return Err(invalid_manifest("syntax"));
    }
    let tbl: &DeTable = inner(&tbl_span);

    let image = tbl
        .get("image")
        .and_then(|v| inner(v).as_str())
        .filter(|value| !value.is_empty())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!("driver manifest is missing `image`"),
            )
        })?;

    let start = tbl
        .get("start")
        .and_then(|v| inner(v).as_str())
        .and_then(BootType::from_str)
        .ok_or_else(|| {
            error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!("driver manifest has an invalid `start` value"),
            )
        })?;

    let has_filter_tbl = match tbl.get("filter") {
        Some(value) if inner(value).as_table().is_some() => true,
        Some(_) => return Err(invalid_manifest("filter")),
        None => false,
    };
    let explicit_role = tbl.get("role").map(|value| {
        inner(value).as_str().and_then(DriverRole::from_str)
            .ok_or_else(|| invalid_manifest("role"))
    }).transpose()?;
    let role = match (has_filter_tbl, explicit_role) {
        (true, None | Some(DriverRole::Filter)) => DriverRole::Filter,
        (false, Some(role)) => role,
        _ => return Err(invalid_manifest("role/filter")),
    };

    let valid_start_role = matches!(
        (start, role),
        (BootType::Boot, DriverRole::Service)
            | (
                BootType::Demand | BootType::Disabled,
                DriverRole::Function | DriverRole::Filter
            )
    );
    if !valid_start_role {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("driver manifest has an invalid start/role combination"),
        ));
    }

    let hwids = match tbl.get("hwids") {
        None => Vec::new(),
        Some(value) => inner(value).as_array().ok_or_else(|| invalid_manifest("hwids"))?
            .iter().map(|value| {
                inner(value).as_str().filter(|value| !value.is_empty())
                    .map(ToString::to_string).ok_or_else(|| invalid_manifest("hwids"))
            }).collect::<Result<Vec<_>, _>>()?,
    };
    let class = tbl.get("class").map(|value| {
        inner(value).as_str().map(ToString::to_string)
            .ok_or_else(|| invalid_manifest("class"))
    }).transpose()?;

    let filter = tbl
        .get("filter")
        .and_then(|v| inner(v).as_table())
        .map(|ftbl| {
            let position = ftbl
                .get("position")
                .and_then(|v| inner(v).as_str())
                .and_then(FilterPosition::from_str)
                .ok_or_else(|| {
                    error_with_message(
                        DriverErrorKind::InvalidParameter,
                        format_args!("filter target is missing"),
                    )
                })?;

            let order = ftbl.get("order").map(|value| {
                inner(value).as_integer().and_then(deint_to_u32)
                    .ok_or_else(|| invalid_manifest("filter.order"))
            }).transpose()?.unwrap_or(100);
            let mut targets = 0;
            for name in ["hwid", "class", "driver"] {
                if let Some(value) = ftbl.get(name) {
                    if inner(value).as_str().is_none_or(str::is_empty) {
                        return Err(invalid_manifest("filter target"));
                    }
                    targets += 1;
                }
            }
            if targets != 1 {
                return Err(invalid_manifest("filter target"));
            }

            let tgt = if let Some(s) = ftbl.get("hwid").and_then(|v| inner(v).as_str()) {
                FilterTarget::Hwid(s.to_string())
            } else if let Some(s) = ftbl.get("class").and_then(|v| inner(v).as_str()) {
                FilterTarget::Class(s.to_string())
            } else if let Some(s) = ftbl.get("driver").and_then(|v| inner(v).as_str()) {
                FilterTarget::Driver(s.to_string())
            } else {
                return Err(error_with_message(
                    DriverErrorKind::InvalidParameter,
                    format_args!("filter target kind is invalid"),
                ));
            };

            Ok::<FilterSpec, KernelError>(FilterSpec {
                position,
                order,
                target: tgt,
            })
        })
        .transpose()?;

    if role == DriverRole::Filter && filter.is_none() {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("driver manifest has incompatible fields"),
        ));
    }

    let mut reg_writes = Vec::new();
    if let Some(value) = tbl.get("registry") {
        let entries = inner(value).as_array().ok_or_else(|| invalid_manifest("registry"))?;
        for entry in entries {
            let table = inner(entry).as_table().ok_or_else(|| invalid_manifest("registry entry"))?;
            let path = table.get("path").and_then(|value| inner(value).as_str())
                .filter(|value| !value.is_empty()).ok_or_else(|| invalid_manifest("registry.path"))?;
            let table_values = table.get("values").and_then(|value| inner(value).as_table())
                .ok_or_else(|| invalid_manifest("registry.values"))?;
            let mut values = Vec::with_capacity(table_values.len());
            for (name, value) in table_values {
                let value = inner(value);
                let data = if let Some(value) = value.as_str() {
                    Data::Str(value.to_string())
                } else if let Some(value) = value.as_integer().and_then(deint_to_u32) {
                    Data::U32(value)
                } else {
                    return Err(invalid_manifest("registry value"));
                };
                values.push((name.to_string(), data));
            }
            reg_writes.push(RegWrite { path: path.to_string(), values });
        }
    }

    Ok(DriverToml {
        image,
        start,
        hwids,
        role,
        class,
        filter,
        reg_writes,
    })
}

fn deint_to_u32(di: &DeInteger) -> Option<u32> {
    let s = di.as_str();
    let n = i128::from_str_radix(s, di.radix()).ok()?;
    u32::try_from(n).ok()
}

fn invalid_manifest(field: &str) -> KernelError {
    error_with_message(DriverErrorKind::InvalidParameter, format_args!("driver manifest has an invalid `{field}`"))
}

async fn ensure_class_key(cls: &str) -> Result<(), KernelError> {
    let class_key = format!("SYSTEM/CurrentControlSet/Class/{}", cls);

    create_key(class_key.clone()).await?;

    create_key(format!("{}/UpperFilters", class_key)).await?;
    create_key(format!("{}/LowerFilters", class_key)).await?;
    Ok(())
}

async fn reg_add_filter_index(
    tgt: &FilterTarget,
    pos: FilterPosition,
    order: u32,
    service: &str,
) -> Result<(), KernelError> {
    let (kind, id) = match tgt {
        FilterTarget::Hwid(s) => ("hwid", s.as_str()),
        FilterTarget::Class(s) => ("class", s.as_str()),
        FilterTarget::Driver(s) => ("driver", s.as_str()),
    };
    let id_key = escape_key(id);
    let pos_s = match pos {
        FilterPosition::Upper => "upper",
        FilterPosition::Lower => "lower",
    };

    let base = format!("SYSTEM/CurrentControlSet/Filters/{}/{}", kind, id_key);
    create_key(base.clone()).await?;

    let pos_path = format!("{}/{}", base, pos_s);
    create_key(pos_path.clone()).await?;

    let svc_path = format!("{}/{}", pos_path, service);
    create_key(svc_path.clone()).await?;

    set_value(&svc_path, "Order", Data::U32(order)).await?;
    set_value(&svc_path, "Service", Data::Str(service.to_string())).await?;
    Ok(())
}

async fn reg_append_class_filter(
    class: &str,
    pos: FilterPosition,
    service: &str,
) -> Result<(), KernelError> {
    let class_key = format!("SYSTEM/CurrentControlSet/Class/{}", class);
    create_key(class_key.clone()).await?;

    let list_key = match pos {
        FilterPosition::Upper => format!("{}/UpperFilters", class_key),
        FilterPosition::Lower => format!("{}/LowerFilters", class_key),
    };

    reg_append_service(&list_key, service).await
}

async fn reg_append_class_member(class: &str, service: &str) -> Result<(), KernelError> {
    let class_key = format!("SYSTEM/CurrentControlSet/Class/{}", class);
    create_key(class_key.clone()).await?;

    let members_key = format!("{}/Members", class_key);
    reg_append_service(&members_key, service).await
}

async fn reg_append_service(key: &str, service: &str) -> Result<(), KernelError> {
    create_key(key.to_string()).await?;
    let values = get_values(key).unwrap_or_default();
    if values.iter().any(|(_, value)| matches!(value, Data::Str(value) if value == service)) {
        return Ok(());
    }
    let index = values.iter().filter_map(|(name, _)| name.parse::<u32>().ok()).max()
        .map(|index| index.checked_add(1).ok_or_else(|| invalid_manifest("registry list index")))
        .transpose()?.unwrap_or(0);
    set_value(key, &index.to_string(), Data::Str(service.to_string())).await
}

fn service_name_from_image(image: &str) -> &str {
    image.rsplit_once('.').map(|(n, _)| n).unwrap_or(image)
}

pub async fn install_driver_toml(toml_path: Path) -> Result<(), KernelError> {
    let driver = parse_driver_toml(&toml_path)
        .await
        .with_context(|| format!("parsing driver manifest `{toml_path:?}`"))?;
    let driver_name = service_name_from_image(&driver.image);

    let key_path = format!("SYSTEM/CurrentControlSet/Services/{}/", driver_name);

    let toml_target_path =
        Path::from_string(&format!("C:/system/toml/{}.toml", driver_name));
    let img_target_path = Path::from_string(&format!("C:/system/mod/{}", driver.image));

    let toml_dir = toml_path.parent().ok_or_else(|| {
        error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("driver manifest path has no parent"),
        )
    })?;
    let img_src_full = toml_dir.clone().join(&driver.image);

    ensure_directory(&Path::from_string("C:/system")).await?;
    ensure_directory(&Path::from_string("C:/system/toml")).await?;
    ensure_directory(&Path::from_string("C:/system/mod")).await?;

    let img_src = File::open(&img_src_full, &[OpenFlags::ReadOnly, OpenFlags::Open]).await?;
    img_src.move_no_copy(&img_target_path).await?;

    let toml_src = File::open(&toml_path, &[OpenFlags::ReadOnly, OpenFlags::Open]).await?;
    toml_src.move_no_copy(&toml_target_path).await?;

    create_key(key_path.clone()).await?;
    set_value(
        &key_path,
        "ImagePath",
        Data::Str(img_target_path.to_string()),
    )
    .await?;
    set_value(
        &key_path,
        "TomlPath",
        Data::Str(toml_target_path.to_string()),
    )
    .await?;
    set_value(&key_path, "Start", Data::U32(driver.start.as_u32())).await?;

    let role_u32 = match driver.role {
        DriverRole::Service => 0,
        DriverRole::Function => 1,
        DriverRole::Filter => 2,
    };
    set_value(&key_path, "Role", Data::U32(role_u32)).await?;

    match driver.role {
        DriverRole::Function => {
            if let Some(cls) = &driver.class {
                set_value(&key_path, "Class", Data::Str(cls.clone())).await?;
                ensure_class_key(cls).await?;
                reg_append_class_member(cls, driver_name).await?;

                if driver.hwids.is_empty() {
                    let class_key = format!("SYSTEM/CurrentControlSet/Class/{}", cls);
                    set_value(&class_key, "Class", Data::Str(driver_name.to_string())).await?;
                    if get_value(&class_key, "Version").await.is_none() {
                        set_value(&class_key, "Version", Data::U32(1))
                            .await
                            .with_context(|| format!("setting class version for `{class_key}`"))?;
                    }
                    if get_value(&class_key, "Description").await.is_none() {
                        let _ =
                            set_value(&class_key, "Description", Data::Str(cls.clone())).await;
                    }
                }
            }

            if !driver.hwids.is_empty() {
                let hwk = format!("{}/Hwids", key_path.trim_end_matches('/'));
                create_key(hwk.clone()).await?;
                for (i, h) in driver.hwids.iter().enumerate() {
                    set_value(&hwk, &format!("{}", i), Data::Str(h.clone())).await?;
                }
            }
        }

        DriverRole::Filter => {
            let f = driver.filter.as_ref().ok_or_else(|| {
                error_with_message(
                    DriverErrorKind::InvalidParameter,
                    format_args!("filter driver is missing its filter table"),
                )
            })?;
            let flt_key = format!("{}/Filter", key_path.trim_end_matches('/'));
            create_key(flt_key.clone()).await?;
            let pos_s = match f.position {
                FilterPosition::Upper => "upper",
                FilterPosition::Lower => "lower",
            };
            set_value(&flt_key, "Position", Data::Str(pos_s.to_string())).await?;
            set_value(&flt_key, "Order", Data::U32(f.order)).await?;
            match &f.target {
                FilterTarget::Hwid(s) => {
                    set_value(&flt_key, "TargetKind", Data::Str("hwid".into())).await?;
                    set_value(&flt_key, "Target", Data::Str(s.clone())).await?;
                }
                FilterTarget::Class(s) => {
                    set_value(&flt_key, "TargetKind", Data::Str("class".into())).await?;
                    set_value(&flt_key, "Target", Data::Str(s.clone())).await?;
                    reg_append_class_filter(s, f.position, driver_name).await?;
                    if driver.start != BootType::Demand {
                        set_value(&key_path, "Start", Data::U32(BootType::Demand.as_u32()))
                            .await?;
                    }
                }
                FilterTarget::Driver(s) => {
                    set_value(&flt_key, "TargetKind", Data::Str("driver".into())).await?;
                    set_value(&flt_key, "Target", Data::Str(s.clone())).await?;
                }
            }
            reg_add_filter_index(&f.target, f.position, f.order, driver_name).await?;
        }

        DriverRole::Service => {}
    }

    for rw in driver.reg_writes.iter() {
        create_key(rw.path.clone()).await?;
        for (name, val) in rw.values.iter() {
            set_value(&rw.path, name, val.clone()).await?;
        }
    }

    Ok(())
}

pub async fn install_prepacked_drivers() -> Result<(), KernelError> {
    let driver_root: &str = "C:/INSTALL/DRIVERS";

    let packages = File::list_dir(&Path::from_string(driver_root))
        .await
        .with_context(|| format!("listing prepacked driver directory `{driver_root}`"))?;

    for pkg in packages {
        let pkg_path = format!("{driver_root}/{pkg}");

        let entries = match File::list_dir(&Path::from_string(&pkg_path)).await {
            Ok(e) => e,
            Err(error) => {
                return Err(
                    error.with_context(format!("listing prepacked driver package `{pkg_path}`"))
                );
            }
        };

        let mut toml_name: Option<String> = None;
        for entry in entries {
            let name_str: &str = entry.as_ref();
            if name_str.to_ascii_lowercase().ends_with(".toml") {
                toml_name = Some(name_str.to_string());
                break;
            }
        }

        let Some(toml_name) = toml_name else {
            continue;
        };

        let toml_path = Path::from_string(&format!("{pkg_path}/{toml_name}"));
        install_driver_toml(toml_path.clone())
            .await
            .with_context(|| format!("installing prepacked driver `{toml_path:?}`"))?;
    }
    Ok(())
}
