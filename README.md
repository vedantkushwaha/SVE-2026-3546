# SVE-2026-3546 - Unsigned code loading for S-LK

This PoC uses it to fuse Secure Boot KEY2 and flash re-signed bootloader files on s5e8825, s5e8835 and s5e9925.

## Exynos SoCs where it is possible to easily fuse KEY2 with this SVE:

- s5e8365
- s5e8535
- s5e8825 (Implemented in this repo)
- s5e8835 (Implemented in this repo — profile + tooling; see [A356E.md](A356E.md) for the flash/fuse status)
- s5e8845
- s5e8855
- s5e9830
- s5e9840
- s5e9925 (Implemented in this repo)
- s5e9945
- s5e9955
- Probably more

## Possible but not straight forward:
- s5e8865
- s5e9965

## Demo

![Demo](AUTH-preview.gif)

## Requirements

- Python 3
- `clang`
- `aarch64-linux-gnu` binutils
- libusb access to the phone

Install the Python packages:

```sh
python3 -m pip install -r requirements.txt
```

Build the Android resigner:

```sh
cargo build --release --manifest-path android-resigner/Cargo.toml
```

Android signer commands: [android-resigner/README.md](android-resigner/README.md).

## 1. Sign BL and PIT

```sh
./sign_bl.py --soc s5e9925 BL.tar.md5 device.pit
```

Outputs:

```text
BL_RESIGNED.tar.md5
device_RESIGNED.pit
```

## 2. Find offsets

```sh
./resolve.py --soc s5e9925 BL_RESIGNED.tar.md5
```

## 3. Build the loader

```sh
./build_loader.sh --soc s5e9925 BL_RESIGNED.tar.md5 device_RESIGNED.pit
```

Outputs:

```text
loader.bin
loader.elf
loader/bundle.bin
```

## 4. Run

```sh
./flash_and_fuse.py --soc s5e9925
```

## Galaxy A35 5G (SM-A356E, s5e8835)

Everything above accepts `--soc s5e8835`. On Windows, `cmd.bat` runs the
whole chain (pit → probe → resign → build → flash/fuse KEY2):

```bat
cmd.bat pit      :: inspect device.pit on its own (no BL needed)
cmd.bat probe    :: static preflight of s5e8835.json against your BL (safe)
cmd.bat resign [bit] [nod2]  :: re-sign BL + PIT
                           (bit = device's current anti-rollback bit;
                            nod2 = downgrade-only, leave the D2 gate stock)
cmd.bat build    :: resolve offsets + build loader
cmd.bat flash    :: flash bundle + burn KEY2 (irreversible)
cmd.bat          :: all of the above in order
```

`pit_info.py` checks a PIT's magic, signed identity record and partition
mappings without needing the BL; `probe_profile.py` validates every
profile boundary against your stock `BL.tar.md5` before anything is
signed. Read [A356E.md](A356E.md) first — the resign step is ready, but
the SVE loader/flash step is **not portable to this LK generation**:
ZJ2 has no Odin reply callback the upstream loader expects, and no A35
KEY2 fuse has ever been completed. Do not run `cmd.bat flash`.

## Disclaimer

This repo is for research purposes. No one else than you is responsible for what you do to your phone, especially if you're modifying it with LLMs.
