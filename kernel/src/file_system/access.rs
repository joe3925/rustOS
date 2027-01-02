use super::acl;
use crate::error::error;
use crate::security::Security;
use kernel_sync::locks::AsyncRwLock;
use kernel_types::error::{FileErrorKind, KernelError};
use kernel_types::fs::Path;
use user_acl::FileRights;

pub(crate) static NAMESPACE: AsyncRwLock<()> = AsyncRwLock::new(());

pub(crate) async fn rights(
    path: &Path,
    security: &Security,
    is_dir: bool,
) -> Result<FileRights, KernelError> {
    let token = security.token.as_ref().ok_or_else(|| error(FileErrorKind::AccessDenied))?;
    acl::resolve(path, token.user_id, &token.groups, &token.deny_only, is_dir).await
}

pub(crate) async fn require(
    path: &Path,
    security: &Security,
    requested: FileRights,
    is_dir: bool,
) -> Result<(), KernelError> {
    if !rights(path, security, is_dir).await?.contains(requested) {
        return Err(error(FileErrorKind::AccessDenied));
    }
    Ok(())
}

pub(crate) async fn create(
    path: &Path,
    security: &Security,
    is_dir: bool,
) -> Result<(), KernelError> {
    let parent = path.parent().ok_or_else(|| error(FileErrorKind::BadPath))?;
    let right = if is_dir { FileRights::CREATE_DIRECTORY } else { FileRights::CREATE_FILE };
    require(&parent, security, right, true).await?;
    if acl::kind(&parent).await? != Some(true) {
        return Err(error(FileErrorKind::PathNotFound));
    }
    let token = security.token.as_ref().ok_or_else(|| error(FileErrorKind::AccessDenied))?;
    acl::begin_create(path, token.user_id).await
}
