set -euo pipefail

image="$RUNNER_TEMP/leeward-ci-seed.img"
mount_dir="$RUNNER_TEMP/leeward-ci-mount"
loop_device=""
image_size=2G
cluster_options=()
if [[ ${1:-} == --benchmark ]]; then
  image_size=5G
  cluster_options=(-S 512 -s 128)
fi

cleanup() {
  if mountpoint -q "$mount_dir"; then
    sudo umount "$mount_dir"
  fi
  if [[ -n "$loop_device" ]]; then
    sudo losetup --detach "$loop_device"
  fi
}
trap cleanup EXIT

truncate -s 0 "$image"
truncate -s "$image_size" "$image"
sgdisk --new=1:2048:0 --typecode=1:0700 --change-name=1:Leeward "$image"

loop_device="$(sudo losetup --find --show --partscan "$image")"
partition="${loop_device}p1"
for _ in {1..10}; do
  [[ -b "$partition" ]] && break
  sleep 0.2
done
[[ -b "$partition" ]]

sudo mkfs.vfat -F 32 "${cluster_options[@]}" -n LEEWARD "$partition"
mkdir -p "$mount_dir"
sudo mount "$partition" "$mount_dir"
sudo mkdir -p \
  "$mount_dir/system/registry" \
  "$mount_dir/system/toml" \
  "$mount_dir/system/mod"
sync

cleanup
trap - EXIT
