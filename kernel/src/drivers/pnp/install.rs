use super::manager::PNP_MANAGER;
use crate::drivers::drive::vfs::VFS;
use crate::error::error;
use crate::executable::pe_loadable::{ImageSource, PELoader, executable_address};
use crate::file_system::file::File;
use crate::registry::{Edit, reg, walk};
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::str::from_utf8;
use driver_package::Driver;
use goblin::pe::characteristic::IMAGE_FILE_EXECUTABLE_IMAGE;
use kernel_sync::locks::AsyncMutex;
use kernel_types::error::{DriverErrorKind, KernelError, RegistryErrorKind};
use kernel_types::fs::{FsCreateParams, FsDeleteParams, Path};
use registry_format::SERVICES_ROOT;
use user_types::fs::OpenFlags;

static INSTALL: AsyncMutex<()> = AsyncMutex::new(());

pub(crate) struct DriverInstallation {
    driver: Driver,
    manifest: Vec<u8>,
    image: Arc<Vec<u8>>,
    manifest_path: Path,
    image_path: Path,
}

pub(crate) fn prepare(
    manifest: Vec<u8>,
    image: Vec<u8>,
) -> Result<DriverInstallation, KernelError> {
    let text = from_utf8(&manifest).map_err(|_| error(DriverErrorKind::InvalidParameter))?;
    let driver = Driver::parse(text)
        .map_err(|reason| error(DriverErrorKind::InvalidParameter).with_context(reason))?;
    let (image_path, manifest_path) = driver.paths(driver.name());
    let image_path = Path::from_string(&image_path)?;
    let manifest_path = Path::from_string(&manifest_path)?;
    let image = Arc::try_new(image).map_err(|_| error(DriverErrorKind::InsufficientResources))?;
    let loader =
        PELoader::from_source(&image_path, ImageSource::Snapshot(image.clone())).map_err(|_| {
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
    Ok(DriverInstallation {
        driver,
        manifest,
        image,
        manifest_path,
        image_path,
    })
}

pub(crate) async fn install(package: DriverInstallation) -> Result<(), KernelError> {
    let _guard = INSTALL.lock().await;
    let driver = package.driver;
    let name = driver.name().to_string();
    let files = [
        (&package.image_path, package.image.as_slice()),
        (&package.manifest_path, package.manifest.as_slice()),
    ];
    let mut created = 0;
    let result = async {
        for (path, bytes) in files {
            VFS.create(FsCreateParams {
                path: path.clone(),
                dir: false,
                flags: OpenFlags::CreateNew,
            })
            .await?;
            created += 1;
            let file = File::open(
                path,
                &[
                    OpenFlags::Open,
                    OpenFlags::ReadWrite,
                    OpenFlags::WriteThrough,
                ],
            )
            .await?;
            let write = async {
                file.write(bytes).await.map_err(|failure| failure.error)?;
                file.flush().await
            }
            .await;
            let close = file.close().await;
            write?;
            close?;
        }

        reg::commit_batch(vec![Edit::MergePersistent(Box::new(move |current| {
            if walk(current, SERVICES_ROOT).is_some_and(|services| {
                services
                    .sub_keys
                    .keys()
                    .any(|service| service.eq_ignore_ascii_case(&name))
            }) {
                return Err(error(RegistryErrorKind::KeyAlreadyExists));
            }
            driver
                .register(current, &name, None)
                .map_err(|reason| error(DriverErrorKind::InvalidParameter).with_context(reason))?;
            Ok(())
        }))])
        .await
    }
    .await;

    if let Err(mut failure) = result {
        for (path, _) in files[..created].iter().rev() {
            if let Err(cleanup) = VFS
                .delete(FsDeleteParams {
                    path: (*path).clone(),
                })
                .await
            {
                failure =
                    failure.with_related_error("removing an unregistered driver file", cleanup);
            }
        }
        return Err(failure);
    }
    PNP_MANAGER.rebuild_index()
}
