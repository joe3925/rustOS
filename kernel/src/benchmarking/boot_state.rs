use alloc::string::ToString;
use alloc::vec::Vec;
use core::str;
use core::array::from_fn;
use crate::file_system::file::File;
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;
use spin::{Mutex, Once};
use crate::platform::{ActivePlatform, BenchmarkPlatform};

const STATE_DIRECTORY: &str = "C:\\bench";
const STATE_PATH: &str = "C:\\bench\\runner-state";

pub(super) fn host_benchpack() -> bool {
    static REQUEST: Once<bool> = Once::new();
    *REQUEST.call_once(|| host_file(b"opt/rustos/bench-pack", 2)
        .is_some_and(|value| value == b"1\0" || value == b"1"))
}

pub(super) fn host_suites() -> Option<&'static [u8]> {
    static SUITES: Once<Option<Vec<u8>>> = Once::new();
    SUITES.call_once(|| host_file(b"opt/rustos/bench-suites", 4096)).as_deref()
}

pub(super) fn host_repetition() -> Option<usize> {
    let bytes = host_file(b"opt/rustos/bench-repetition", 32)?;
    str::from_utf8(&bytes).ok()?.trim_end_matches('\0').parse::<usize>().ok()
        .filter(|&value| value > 0)
}

pub async fn current_repetition() -> usize {
    if let Some(repetition) = host_repetition() {
        return repetition;
    }
    let Ok(file) = File::open(
        &Path::from_string(STATE_PATH).expect("valid built-in path"),
        &[OpenFlags::Open, OpenFlags::ReadOnly],
    )
    .await
    else {
        return 1;
    };

    let mut bytes = [0; 32];
    let read = file.read(&mut bytes).await.ok();
    let _ = file.close().await;

    read.and_then(|len| str::from_utf8(&bytes[..len]).ok())
        .and_then(|value| value.trim().parse().ok())
        .filter(|repetition| *repetition > 0)
        .unwrap_or(1)
}

pub async fn persist_next_repetition(current: usize) -> bool {
    if File::make_dir(&Path::from_string(STATE_DIRECTORY).expect("valid built-in path"))
        .await
        .is_err()
    {
        return false;
    }

    let path = Path::from_string(STATE_PATH).expect("valid built-in path");
    let mut file = match File::open(&path, &[OpenFlags::Create, OpenFlags::WriteThrough]).await {
        Ok(file) => file,
        Err(_) => {
            match File::open(
                &path,
                &[
                    OpenFlags::Open,
                    OpenFlags::ReadWrite,
                    OpenFlags::WriteThrough,
                ],
            )
            .await
            {
                Ok(file) => file,
                Err(_) => return false,
            }
        }
    };

    let encoded = current.saturating_add(1).to_string();
    let written = file.set_len(0).await.is_ok() && file.write(encoded.as_bytes()).await.is_ok();
    let closed = file.close().await.is_ok();
    written && closed
}

pub fn host_file(name: &[u8], limit: usize) -> Option<Vec<u8>> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock();
    let config = ActivePlatform::open_fw_cfg()?;
    let select = |key| ActivePlatform::select_fw_cfg(&config, key);
    let read = || ActivePlatform::read_fw_cfg(&config);
    select(0);
    if from_fn(|_| read()) != *b"QEMU" { return None; }
    select(0x19);
    let count = u32::from_be_bytes(from_fn(|_| read()));
    for _ in 0..count.min(u32::from(u16::MAX)) {
        let entry: [u8; 64] = from_fn(|_| read());
        let end = entry[8..].iter().position(|&byte| byte == 0)?;
        if &entry[8..8 + end] != name { continue; }
        let size = u32::from_be_bytes(entry[..4].try_into().ok()?) as usize;
        if size > limit { return None; }
        select(u16::from_be_bytes([entry[4], entry[5]]));
        return Some((0..size).map(|_| read()).collect());
    }
    None
}
