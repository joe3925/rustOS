use crate::error::error;
use crate::executable::pe_loadable::{ImageSource, PELoader, executable_address};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str::from_utf8;
use driver_package::Driver;
use goblin::pe::characteristic::IMAGE_FILE_EXECUTABLE_IMAGE;
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::fs::Path;

pub(crate) fn validate(manifest: Vec<u8>, image: Vec<u8>) -> Result<(), KernelError> {
    let text = from_utf8(&manifest).map_err(|_| error(DriverErrorKind::InvalidParameter))?;
    let driver = Driver::parse_installation(text)
        .map_err(|reason| error(DriverErrorKind::InvalidParameter).with_context(reason))?;
    let (image_path, manifest_path) = driver.paths(driver.name());
    let image_path = Path::from_string(&image_path)?;
    Path::from_string(&manifest_path)?;
    let image = Arc::try_new(image).map_err(|_| error(DriverErrorKind::InsufficientResources))?;
    let loader =
        PELoader::from_source(&image_path, ImageSource::Snapshot(image), None).map_err(|_| {
            error(DriverErrorKind::InvalidParameter).with_context("invalid driver image")
        })?;
    let pe = &loader.pe;
    if !pe.is_dll
        || pe.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0
        || !pe.exports.iter().any(|export| {
            export.name.as_deref() == Some("DriverEntry")
                && pe
                    .loaded_image_base
                    .as_u64()
                    .checked_add(export.rva)
                    .is_some_and(|pc| executable_address(pe, pc))
        })
    {
        return Err(error(DriverErrorKind::InvalidParameter)
            .with_context("expected a driver DLL with DriverEntry"));
    }
    Ok(())
}
